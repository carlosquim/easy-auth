import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  InvalidRbacPolicyError,
  RbacResolutionError,
  createAuthorizer,
  createPermissionMatcher,
  permissionMatches,
  type AuthPrincipal,
  type RoleDefinition,
} from "../../src/index.js";

const BASE_ROLES: readonly RoleDefinition[] = [
  {
    name: "viewer",
    permissions: ["invoices:read", "reports:read"],
  },
  {
    name: "editor",
    extends: ["viewer"],
    permissions: ["invoices:write"],
  },
  {
    name: "auditor",
    extends: ["viewer"],
    permissions: ["audit:read"],
  },
  {
    name: "admin",
    extends: ["editor", "auditor"],
    permissions: ["invoices:approve", "users:invite"],
  },
];

const ALICE: AuthPrincipal = {
  subject: "google:alice-sub-1",
  provider: "google",
  providerSub: "alice-sub-1",
  appId: "billing-app",
  appUserId: "usr_alice",
};

describe("Security: RBAC Policy, Default-Deny, Cycles, and Scope Isolation (SEC-019..SEC-021)", () => {
  it("SEC-019: enforces default-deny for unauthenticated principals, empty grants, unknown roles, and resolver errors", async () => {
    const warnings: string[] = [];
    const authorizer = createAuthorizer({
      roles: BASE_ROLES,
      resolver: {
        async resolve(principal) {
          if (principal.subject === "google:stale") {
            return { roles: ["deleted_role"] };
          }
          if (principal.subject === "google:broken") {
            throw new Error("DB connection failed with secret password=hunter2");
          }
          return { roles: [] };
        },
      },
      onWarning: (msg) => warnings.push(msg),
    });

    // Null / undefined / empty-subject principals
    assert.deepEqual(await authorizer.explain(null, "invoices:read"), {
      allowed: false,
      reason: "unauthenticated",
    });
    assert.equal(await authorizer.can(undefined, "invoices:read"), false);
    assert.equal(await authorizer.can({ subject: "" }, "invoices:read"), false);
    assert.equal(await authorizer.hasRole(null, "admin"), false);
    assert.equal(await authorizer.canAll(null, [{ permission: "invoices:read" }]), false);
    assert.equal(await authorizer.canAny(null, [{ permission: "invoices:read" }]), false);

    // Empty grants
    assert.deepEqual(await authorizer.explain(ALICE, "invoices:read"), {
      allowed: false,
      reason: "missing_permission",
    });

    // Unknown role yields zero permissions and emits warning
    const staleDecision = await authorizer.explain({ subject: "google:stale" }, "invoices:read");
    assert.deepEqual(staleDecision, { allowed: false, reason: "missing_permission" });
    assert.ok(warnings.some((w) => w.includes("deleted_role")));

    // Resolver throw fails closed with RbacResolutionError (never leaks raw DB error message)
    await assert.rejects(
      () => authorizer.can({ subject: "google:broken" }, "invoices:read"),
      (err: unknown) => err instanceof RbacResolutionError && !err.message.includes("hunter2"),
    );
  });

  it("SEC-020: rejects self-cycles, 2-node/3-node cycles, unknown parents, and duplicate roles at init; flattens valid DAGs", async () => {
    // Self-cycle
    assert.throws(
      () =>
        createAuthorizer({
          roles: [{ name: "loop", permissions: ["a:b"], extends: ["loop"] }],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );

    // 2-node cycle
    assert.throws(
      () =>
        createAuthorizer({
          roles: [
            { name: "roleA", permissions: ["a:read"], extends: ["roleB"] },
            { name: "roleB", permissions: ["b:read"], extends: ["roleA"] },
          ],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );

    // 3-node cycle
    assert.throws(
      () =>
        createAuthorizer({
          roles: [
            { name: "r1", permissions: ["a:read"], extends: ["r2"] },
            { name: "r2", permissions: ["b:read"], extends: ["r3"] },
            { name: "r3", permissions: ["c:read"], extends: ["r1"] },
          ],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );

    // Unknown parent role
    assert.throws(
      () =>
        createAuthorizer({
          roles: [{ name: "child", permissions: ["a:read"], extends: ["missing"] }],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );

    // Duplicate role names
    assert.throws(
      () =>
        createAuthorizer({
          roles: [
            { name: "dup", permissions: ["a:read"] },
            { name: "dup", permissions: ["b:read"] },
          ],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );

    // Valid diamond DAG: admin -> editor -> viewer, admin -> auditor -> viewer
    const authorizer = createAuthorizer({
      roles: BASE_ROLES,
      resolver: { async resolve() { return { roles: ["admin"] }; } },
    });
    assert.equal(await authorizer.can(ALICE, "invoices:read"), true);
    assert.equal(await authorizer.can(ALICE, "invoices:write"), true);
    assert.equal(await authorizer.can(ALICE, "audit:read"), true);
    assert.equal(await authorizer.can(ALICE, "invoices:approve"), true);
    assert.equal(await authorizer.hasRole(ALICE, "viewer"), true);
    assert.equal(await authorizer.hasRole(ALICE, "editor"), true);
    assert.equal(await authorizer.hasRole(ALICE, "auditor"), true);
    assert.equal(await authorizer.hasRole(ALICE, "admin"), true);
  });

  it("SEC-021: enforces strict scope isolation and gates wildcard permissions behind allowWildcards", async () => {
    const warnings: string[] = [];

    // Wildcards rejected in role definitions by default
    assert.throws(
      () =>
        createAuthorizer({
          roles: [{ name: "super", permissions: ["*"] }],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );
    assert.throws(
      () =>
        createAuthorizer({
          roles: [{ name: "inv_all", permissions: ["invoices:*"] }],
          resolver: { async resolve() { return { roles: [] }; } },
        }),
      InvalidRbacPolicyError,
    );

    // Wildcards in directPermissions ignored when allowWildcards is false
    const scopedAuth = createAuthorizer({
      roles: BASE_ROLES,
      resolver: {
        async resolve() {
          return {
            roles: [{ role: "admin", scope: { type: "org", id: "org_1" } }],
            directPermissions: [
              { permission: "*", scope: { type: "org", id: "org_1" } },
              { permission: "invoices:*", scope: { type: "org", id: "org_2" } },
              { permission: "exports:run", scope: { type: "org", id: "org_1" } },
            ],
          };
        },
      },
      onWarning: (msg) => warnings.push(msg),
    });

    assert.equal(
      await scopedAuth.can(ALICE, "invoices:approve", { scope: { type: "org", id: "org_1" } }),
      true,
    );
    // Cross-org denied with scope_mismatch
    assert.deepEqual(
      await scopedAuth.explain(ALICE, "invoices:approve", { scope: { type: "org", id: "org_2" } }),
      { allowed: false, reason: "scope_mismatch" },
    );
    // Scoped grant MUST NOT satisfy global check
    assert.deepEqual(await scopedAuth.explain(ALICE, "invoices:approve"), {
      allowed: false,
      reason: "scope_mismatch",
    });
    // Wildcard directPermissions were ignored with warnings
    assert.equal(
      await scopedAuth.can(ALICE, "billing:delete", { scope: { type: "org", id: "org_1" } }),
      false,
    );
    assert.ok(warnings.length >= 2);

    // Global grant applies to scoped check by default, denied when globalGrantsApplyToScopes: false
    const globalAllow = createAuthorizer({
      roles: BASE_ROLES,
      globalGrantsApplyToScopes: true,
      resolver: { async resolve() { return { roles: ["viewer"] }; } },
    });
    const globalDeny = createAuthorizer({
      roles: BASE_ROLES,
      globalGrantsApplyToScopes: false,
      resolver: { async resolve() { return { roles: ["viewer"] }; } },
    });
    assert.equal(
      await globalAllow.can(ALICE, "invoices:read", { scope: { type: "org", id: "org_99" } }),
      true,
    );
    assert.equal(
      await globalDeny.can(ALICE, "invoices:read", { scope: { type: "org", id: "org_99" } }),
      false,
    );

    // Opt-in allowWildcards: true matches exact resource prefix only
    assert.equal(permissionMatches("invoices:*", "invoices:read", true), true);
    assert.equal(permissionMatches("invoices:*", "invoices_v2:read", true), false);
    assert.equal(permissionMatches("*", "anything:read", true), true);
    assert.equal(permissionMatches("*", "*", true), false); // never allow requesting a wildcard
  });

  it("supports ABAC-lite predicates that narrow granted permissions and fail closed on throw", async () => {
    let predicateCalled = false;
    const authorizer = createAuthorizer({
      roles: [
        { name: "editor", permissions: ["invoices:write"] },
        { name: "viewer", permissions: ["invoices:read"] },
      ],
      predicates: {
        "invoices:write": ({ principal, resource }) => {
          predicateCalled = true;
          const doc = resource as { ownerId?: string; crash?: boolean } | undefined;
          if (doc?.crash) {
            throw new Error("predicate failure");
          }
          return doc?.ownerId === principal.appUserId;
        },
      },
      resolver: {
        async resolve(principal) {
          return principal.subject === ALICE.subject ? { roles: ["editor"] } : { roles: ["viewer"] };
        },
      },
    });

    // Missing base permission never invokes predicate to bypass
    const bobDecision = await authorizer.explain(
      { subject: "google:bob", appUserId: "usr_bob" },
      "invoices:write",
      { resource: { ownerId: "usr_bob" } },
    );
    assert.deepEqual(bobDecision, { allowed: false, reason: "missing_permission" });
    assert.equal(predicateCalled, false);

    // Matching owner allowed
    const allowedDecision = await authorizer.explain(ALICE, "invoices:write", {
      resource: { ownerId: "usr_alice" },
    });
    assert.equal(allowedDecision.allowed, true);
    assert.equal(allowedDecision.reason, "matched_predicate");
    assert.equal(allowedDecision.matchedRole, "editor");

    // Non-matching owner denied
    const deniedDecision = await authorizer.explain(ALICE, "invoices:write", {
      resource: { ownerId: "usr_other" },
    });
    assert.deepEqual(deniedDecision, { allowed: false, reason: "predicate_denied" });

    // Throwing predicate fails closed with RbacResolutionError
    await assert.rejects(
      () => authorizer.can(ALICE, "invoices:write", { resource: { crash: true } }),
      RbacResolutionError,
    );
  });

  it("memoizes RoleResolver per request context object and produces matching UI snapshots", async () => {
    let calls = 0;
    const authorizer = createAuthorizer<object>({
      roles: BASE_ROLES,
      resolver: {
        async resolve() {
          calls += 1;
          return {
            roles: [{ role: "editor", scope: { type: "org", id: "org_1" } }],
            directPermissions: [{ permission: "reports:export", scope: { type: "org", id: "org_1" } }],
          };
        },
      },
    });

    const reqCtx = { requestId: "req-1" };
    const allOk = await authorizer.canAll(
      ALICE,
      [
        { permission: "invoices:read", scope: { type: "org", id: "org_1" } },
        { permission: "invoices:write", scope: { type: "org", id: "org_1" } },
        { permission: "reports:export", scope: { type: "org", id: "org_1" } },
      ],
      reqCtx,
    );
    assert.equal(allOk, true);
    assert.equal(calls, 1);

    const anyOk = await authorizer.canAny(
      ALICE,
      [
        { permission: "invoices:approve", scope: { type: "org", id: "org_1" } },
        { permission: "invoices:write", scope: { type: "org", id: "org_1" } },
      ],
      reqCtx,
    );
    assert.equal(anyOk, true);
    assert.equal(calls, 1);

    const snap = await authorizer.snapshot(ALICE, reqCtx);
    const matcher = createPermissionMatcher(snap);
    assert.equal(matcher.can("invoices:read", { type: "org", id: "org_1" }), true);
    assert.equal(matcher.can("invoices:write", { type: "org", id: "org_1" }), true);
    assert.equal(matcher.can("reports:export", { type: "org", id: "org_1" }), true);
    assert.equal(matcher.can("invoices:approve", { type: "org", id: "org_1" }), false);
    assert.equal(matcher.can("invoices:read", { type: "org", id: "org_2" }), false);
    assert.equal(matcher.hasRole("viewer", { type: "org", id: "org_1" }), true);
    assert.equal(matcher.hasRole("admin", { type: "org", id: "org_1" }), false);
  });
});
