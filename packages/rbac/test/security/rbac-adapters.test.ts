import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  requirePermission as expressRequirePermission,
  type ExpressRequestLike,
  type ExpressResponseLike,
} from "../../src/adapters/express.js";
import {
  requirePermission as fastifyRequirePermission,
  type FastifyReplyLike,
  type FastifyRequestLike,
} from "../../src/adapters/fastify.js";
import { withPermission, withRole } from "../../src/adapters/next.js";
import { createRbacReact, type ReactContextLike, type ReactLike } from "../../src/adapters/react.js";
import { createAuthorizer, type AuthPrincipal } from "../../src/index.js";

const ROLES = [
  { name: "secret_billing_approver", permissions: ["invoices:approve"] },
  { name: "viewer", permissions: ["invoices:read"] },
];

const ALICE: AuthPrincipal = { subject: "google:alice", appUserId: "usr_alice" };
const BROKEN: AuthPrincipal = { subject: "google:broken", appUserId: "usr_broken" };

function buildAuthorizer<TContext>() {
  return createAuthorizer<TContext>({
    roles: ROLES,
    resolver: {
      async resolve(principal) {
        if (principal.subject === BROKEN.subject) {
          throw new Error("internal resolver secret details");
        }
        if (principal.subject === ALICE.subject) {
          return { roles: [{ role: "secret_billing_approver", scope: { type: "org", id: "org_1" } }] };
        }
        return { roles: ["viewer"] };
      },
    },
  });
}

describe("Security: RBAC Framework Adapters & Error Non-Leakage (SEC-019, SEC-022)", () => {
  it("Express guard returns generic 401/403/503 without leaking role or permission names", async () => {
    const authorizer = buildAuthorizer<ExpressRequestLike>();
    const middleware = expressRequirePermission(authorizer, "invoices:approve", (req) => ({
      type: "org",
      id: req.params?.["orgId"] ?? "",
    }));

    const callExpress = async (req: ExpressRequestLike) => {
      let status = 200;
      let body: unknown;
      let nextCalled = false;
      const res: ExpressResponseLike = {
        status(code) {
          status = code;
          return res;
        },
        json(payload) {
          body = payload;
          return payload;
        },
      };
      await middleware(req, res, () => {
        nextCalled = true;
      });
      return { status, body, nextCalled };
    };

    // Unauthenticated -> 401
    const unauth = await callExpress({ params: { orgId: "org_1" } });
    assert.equal(unauth.status, 401);
    assert.deepEqual(unauth.body, { error: "UNAUTHENTICATED" });
    assert.equal(unauth.nextCalled, false);

    // Wrong org -> 403 without leaking policy internals
    const forbidden = await callExpress({ authPrincipal: ALICE, params: { orgId: "org_2" } });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, { error: "FORBIDDEN" });
    assert.equal(JSON.stringify(forbidden.body).includes("invoices:approve"), false);
    assert.equal(JSON.stringify(forbidden.body).includes("secret_billing_approver"), false);
    assert.equal(forbidden.nextCalled, false);

    // Resolver error -> 503 fail closed
    const unavailable = await callExpress({ authPrincipal: BROKEN, params: { orgId: "org_1" } });
    assert.equal(unavailable.status, 503);
    assert.deepEqual(unavailable.body, { error: "AUTHORIZATION_UNAVAILABLE" });
    assert.equal(JSON.stringify(unavailable.body).includes("internal resolver"), false);

    // Allowed -> next()
    const allowed = await callExpress({ authPrincipal: ALICE, params: { orgId: "org_1" } });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.nextCalled, true);
  });

  it("Fastify hook returns generic 401/403/503 and passes through when authorized", async () => {
    const authorizer = buildAuthorizer<FastifyRequestLike>();
    const preHandler = fastifyRequirePermission(authorizer, "invoices:approve", (req) => ({
      type: "org",
      id: (req.params as { orgId?: string } | undefined)?.orgId ?? "",
    }));

    const callFastify = async (request: FastifyRequestLike) => {
      let status = 200;
      let sent = false;
      let body: unknown;
      const reply: FastifyReplyLike = {
        code(code) {
          status = code;
          return reply;
        },
        send(payload) {
          sent = true;
          body = payload;
          return payload;
        },
      };
      await preHandler(request, reply);
      return { status, sent, body };
    };

    const unauth = await callFastify({ params: { orgId: "org_1" } });
    assert.equal(unauth.status, 401);
    assert.deepEqual(unauth.body, { error: "UNAUTHENTICATED" });

    const forbidden = await callFastify({ authPrincipal: ALICE, params: { orgId: "org_2" } });
    assert.equal(forbidden.status, 403);
    assert.deepEqual(forbidden.body, { error: "FORBIDDEN" });

    const unavailable = await callFastify({ authPrincipal: BROKEN, params: { orgId: "org_1" } });
    assert.equal(unavailable.status, 503);
    assert.deepEqual(unavailable.body, { error: "AUTHORIZATION_UNAVAILABLE" });

    const allowed = await callFastify({ authPrincipal: ALICE, params: { orgId: "org_1" } });
    assert.equal(allowed.sent, false);
    assert.equal(allowed.status, 200);
  });

  it("Next.js wrappers return generic 401/403/503 Responses and invoke handler on allow", async () => {
    const authorizer = buildAuthorizer<Request>();

    const makeHandler = (principal: AuthPrincipal | null, orgId: string) =>
      withPermission(
        authorizer,
        "invoices:approve",
        {
          getPrincipal: () => principal,
          resolveScope: () => ({ type: "org", id: orgId }),
        },
        async (_req, { principal: verified }) => Response.json({ ok: true, sub: verified.subject }),
      );

    const req = new Request("https://app.example/api/invoices/approve", { method: "POST" });

    const unauthRes = await makeHandler(null, "org_1")(req, {});
    assert.equal(unauthRes.status, 401);
    assert.deepEqual(await unauthRes.json(), { error: "UNAUTHENTICATED" });

    const forbiddenRes = await makeHandler(ALICE, "org_2")(req, {});
    assert.equal(forbiddenRes.status, 403);
    assert.deepEqual(await forbiddenRes.json(), { error: "FORBIDDEN" });

    const unavailableRes = await makeHandler(BROKEN, "org_1")(req, {});
    assert.equal(unavailableRes.status, 503);
    assert.deepEqual(await unavailableRes.json(), { error: "AUTHORIZATION_UNAVAILABLE" });

    const allowedRes = await makeHandler(ALICE, "org_1")(req, {});
    assert.equal(allowedRes.status, 200);
    assert.deepEqual(await allowedRes.json(), { ok: true, sub: ALICE.subject });

    const roleHandler = withRole(
      authorizer,
      "secret_billing_approver",
      {
        getPrincipal: () => ALICE,
        resolveScope: () => ({ type: "org", id: "org_1" }),
      },
      async () => Response.json({ roleOk: true }),
    );
    const roleRes = await roleHandler(req, {});
    assert.equal(roleRes.status, 200);
    assert.deepEqual(await roleRes.json(), { roleOk: true });
  });

  it("React helpers default-deny outside provider and mirror snapshot permissions", () => {
    const contextValues = new WeakMap<object, unknown>();
    const mockReact: ReactLike = {
      createContext<T>(defaultValue: T): ReactContextLike<T> {
        const provider = { defaultValue };
        return { Provider: provider };
      },
      useContext<T>(context: ReactContextLike<T>): T {
        const provider = context.Provider as { defaultValue: T };
        if (contextValues.has(provider)) {
          return contextValues.get(provider) as T;
        }
        return provider.defaultValue;
      },
      createElement(type, props) {
        if (type !== null && typeof type === "object" && props !== null && "value" in props) {
          contextValues.set(type, props["value"]);
        }
        return { type, props };
      },
      useMemo(factory) {
        return factory();
      },
    };

    const { RbacProvider, useCan, useHasRole, Can } = createRbacReact(mockReact);

    // Outside provider -> default deny
    assert.equal(useCan("invoices:read"), false);
    assert.equal(useHasRole("viewer"), false);
    assert.equal(Can({ permission: "invoices:read", children: "VIEW", fallback: "DENY" }), "DENY");

    // Provide snapshot
    RbacProvider({
      snapshot: {
        roles: [{ role: "viewer", scope: { type: "org", id: "org_1" } }],
        permissions: [{ permission: "invoices:read", scope: { type: "org", id: "org_1" } }],
      },
      children: null,
    });

    assert.equal(useCan("invoices:read", { type: "org", id: "org_1" }), true);
    assert.equal(useCan("invoices:read", { type: "org", id: "org_2" }), false);
    assert.equal(useHasRole("viewer", { type: "org", id: "org_1" }), true);
    assert.equal(useHasRole("admin", { type: "org", id: "org_1" }), false);
    assert.equal(
      Can({ permission: "invoices:read", scope: { type: "org", id: "org_1" }, children: "VIEW", fallback: "DENY" }),
      "VIEW",
    );
    assert.equal(
      Can({ permission: "invoices:approve", scope: { type: "org", id: "org_1" }, children: "APPROVE", fallback: "DENY" }),
      "DENY",
    );
  });
});
