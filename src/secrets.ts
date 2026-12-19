/**
 * Heuristic: does a secret name look like a credential that can publish or deploy?
 * (package registries, container registries, cloud providers, signing keys, PATs, app keys)
 */
const PUBLISH_PARTS = [
  "NPM", "YARN", "PYPI", "TWINE", "CARGO", "CRATES", "CRATESIO", "RUBYGEMS", "GEM", "NUGET",
  "MAVEN", "SONATYPE", "OSSRH", "GRADLE", "HEX", "PUBDEV", "COCOAPODS", "PACKAGIST",
  "DOCKER", "DOCKERHUB", "GHCR", "QUAY", "ECR", "GCR", "ACR", "REGISTRY",
  "AWS", "GCP", "GCLOUD", "GOOGLE", "AZURE", "CLOUDFLARE", "VERCEL", "NETLIFY", "FLY", "HEROKU",
  "GPG", "PGP", "SIGNING", "COSIGN", "SIGSTORE", "APT", "DEB", "RPM", "PPA",
  "PUBLISH", "RELEASE", "DEPLOY", "PAT",
];

const PUBLISH_SUFFIXES = ["PRIVATE_KEY", "SIGNING_KEY", "APP_KEY", "DEPLOY_KEY", "SSH_KEY"];

const IGNORED = new Set(["GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"]);

/** Read-only credentials, identifiers and hook/URL values: not publish credentials. */
const NOT_CREDENTIAL = /(_RO|_READONLY|_READ_ONLY|_READ|_ID|_IDS|_HOOK|_WEBHOOK|_URL|_URI|_ENDPOINT|_HOST|_REGION|_USER|_USERNAME|_EMAIL|_NAME)$/;

export function isPublishSecret(name: string): boolean {
  const upper = name.toUpperCase();
  if (IGNORED.has(upper)) return false;
  if (NOT_CREDENTIAL.test(upper)) return false;
  if (PUBLISH_SUFFIXES.some((s) => upper.endsWith(s))) return true;
  const parts = upper.split(/[^A-Z0-9]+/).filter(Boolean);
  return parts.some((p) => PUBLISH_PARTS.includes(p));
}

/**
 * Environments GitHub or common integrations create on their own (Copilot coding agent, Pages,
 * Vercel previews). Usually without secrets; only reported when their secrets are known.
 */
export function isAutoEnvironment(name: string): boolean {
  const n = name.trim().toLowerCase();
  return n === "copilot" || n === "github-pages" || n === "preview" || n.startsWith("preview – ") || n.startsWith("preview - ");
}
