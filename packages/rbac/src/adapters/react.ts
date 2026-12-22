import { createPermissionMatcher, type PermissionMatcher, type PermissionMatcherOptions } from "../matcher.js";
import type { AuthScope, PermissionSnapshot } from "../types.js";

export { createPermissionMatcher, type PermissionMatcher, type PermissionMatcherOptions };

export interface ReactContextLike<T> {
  readonly Provider: unknown;
}

/** Minimal structural React runtime interface avoiding any runtime or `@types/react` dependency. */
export interface ReactLike {
  createContext<T>(defaultValue: T): ReactContextLike<T>;
  useContext<T>(context: ReactContextLike<T>): T;
  createElement(type: unknown, props: Record<string, unknown> | null, ...children: unknown[]): unknown;
  useMemo<T>(factory: () => T, deps: readonly unknown[]): T;
}

export interface RbacProviderProps extends PermissionMatcherOptions {
  readonly snapshot: PermissionSnapshot | null | undefined;
  readonly children?: unknown;
}

export interface CanProps {
  readonly permission: string;
  readonly scope?: AuthScope | undefined;
  readonly fallback?: unknown;
  readonly children?: unknown;
}

export interface RbacReactBindings {
  /**
   * Provides a `PermissionSnapshot` to descendant components for **UI rendering convenience only**.
   * Never treat client-side checks as a security boundary; enforce `@easy-auth/rbac` guards on your backend.
   */
  readonly RbacProvider: (props: RbacProviderProps) => unknown;
  /** Returns `true` if the snapshot grants `permission` (and optional `scope`). UI-only helper. */
  readonly useCan: (permission: string, scope?: AuthScope) => boolean;
  /** Returns `true` if the snapshot grants `roleName` (and optional `scope`). UI-only helper. */
  readonly useHasRole: (roleName: string, scope?: AuthScope) => boolean;
  /** Conditionally renders `children` (or `fallback`) based on permission snapshot. UI-only helper. */
  readonly Can: (props: CanProps) => unknown;
}

const DENY_ALL_MATCHER: PermissionMatcher = {
  can: () => false,
  hasRole: () => false,
};

/**
 * Factory creating React RBAC UI helpers bound to the caller's React instance.
 * All helpers default-deny when outside an `RbacProvider` or given a null snapshot.
 */
export function createRbacReact(react: ReactLike): RbacReactBindings {
  const RbacContext = react.createContext<PermissionMatcher>(DENY_ALL_MATCHER);

  function RbacProvider(props: RbacProviderProps): unknown {
    const matcher = react.useMemo(() => {
      if (props.snapshot === null || props.snapshot === undefined) {
        return DENY_ALL_MATCHER;
      }
      return createPermissionMatcher(props.snapshot, {
        allowWildcards: props.allowWildcards,
        globalGrantsApplyToScopes: props.globalGrantsApplyToScopes,
      });
    }, [props.snapshot, props.allowWildcards, props.globalGrantsApplyToScopes]);

    return react.createElement(RbacContext.Provider, { value: matcher }, props.children);
  }

  function useCan(permission: string, scope?: AuthScope): boolean {
    const matcher = react.useContext(RbacContext);
    return matcher.can(permission, scope);
  }

  function useHasRole(roleName: string, scope?: AuthScope): boolean {
    const matcher = react.useContext(RbacContext);
    return matcher.hasRole(roleName, scope);
  }

  function Can(props: CanProps): unknown {
    const allowed = useCan(props.permission, props.scope);
    return allowed ? (props.children ?? null) : (props.fallback ?? null);
  }

  return {
    RbacProvider,
    useCan,
    useHasRole,
    Can,
  };
}
