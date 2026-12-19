import type { RequestContext } from "./context.js";

export type RouteHandler = (ctx: RequestContext) => Promise<void> | void;

interface CompiledRoute {
  method: string;
  pattern: RegExp;
  paramNames: string[];
  handler: RouteHandler;
}

function compilePath(pathTemplate: string): { pattern: RegExp; paramNames: string[] } {
  const paramNames: string[] = [];
  const escaped = pathTemplate
    .split("/")
    .map((segment) => {
      if (segment.startsWith(":")) {
        paramNames.push(segment.slice(1));
        return "([^/]+)";
      }
      return segment.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    })
    .join("/");

  return {
    pattern: new RegExp(`^${escaped}$`),
    paramNames
  };
}

export class Router {
  private readonly routes: CompiledRoute[] = [];

  register(method: string, pathTemplate: string, handler: RouteHandler): void {
    const { pattern, paramNames } = compilePath(pathTemplate);
    this.routes.push({
      method: method.toUpperCase(),
      pattern,
      paramNames,
      handler
    });
  }

  match(method: string, pathname: string): { handler: RouteHandler; params: Record<string, string> } | null {
    const upperMethod = method.toUpperCase();
    for (const route of this.routes) {
      if (route.method !== upperMethod) continue;
      const match = route.pattern.exec(pathname);
      if (!match) continue;

      const params: Record<string, string> = {};
      for (let i = 0; i < route.paramNames.length; i += 1) {
        const key = route.paramNames[i]!;
        params[key] = decodeURIComponent(match[i + 1] ?? "");
      }
      return { handler: route.handler, params };
    }
    return null;
  }
}
