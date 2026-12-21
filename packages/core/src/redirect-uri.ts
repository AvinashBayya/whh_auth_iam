// Redirect and post-logout addresses of an application (docs/api/stage-3-contract.md section 3.2).
// Checked by the operator commands before anything is stored. The library compares a request's
// address with the stored ones by exact string, so an address is stored exactly as given and this
// check only refuses; it never rewrites.
//
//   - an absolute URL with scheme https and a host;
//   - plain http only for http://localhost:{port} and http://127.0.0.1:{port} (any path), and only
//     when loopback addresses are allowed: DEPLOYMENT_MODE local, or NODE_ENV development or test
//     (decision D-1);
//   - never a fragment, a "*" anywhere, a user name or password, white space or a control
//     character.

export const MAX_ADDRESSES_PER_KIND = 20;
const MAX_LENGTH = 2000;

/** Whether http://localhost:{port} and http://127.0.0.1:{port} may be registered (decision D-1). */
export function httpLoopbackAllowed(nodeEnv: string, deploymentMode: string): boolean {
  return deploymentMode === "local" || nodeEnv === "development" || nodeEnv === "test";
}

/** Why `uri` cannot be registered, or null when it can. */
export function redirectUriProblem(uri: unknown, opts: { allowHttpLoopback: boolean }): string | null {
  if (typeof uri !== "string" || uri.length === 0) return "is empty";
  if (uri.length > MAX_LENGTH) return `is longer than ${MAX_LENGTH} characters`;
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(uri)) return "contains white space or a control character";
  if (uri.includes("*")) return "contains a *";
  if (uri.includes("#")) return "contains a fragment (#)";
  if (uri.includes("\\")) return "contains a backslash";
  const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?]*)/i.exec(uri);
  if (!m) return "is not an absolute URL";
  // Judged on the string as stored: the URL parser would read an https address with three slashes
  // and no host as if the path were the host.
  if (m[2] === "") return "has no host";
  if (m[2]!.includes("@")) return "contains a user name or password";
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return "is not an absolute URL";
  }
  if (url.username !== "" || url.password !== "") return "contains a user name or password";
  if (url.hostname === "") return "has no host";
  if (m[1] === "https") return null;
  if (m[1] === "http") {
    if (!opts.allowHttpLoopback) return "must use https";
    if (!/^http:\/\/(localhost|127\.0\.0\.1):[0-9]{1,5}(?:[/?]|$)/.test(uri)) {
      return "may use http only as http://localhost:{port} or http://127.0.0.1:{port}";
    }
    return null;
  }
  return "must use https";
}
