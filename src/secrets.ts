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

export function isPublishSecret(name: string): boolean {
  const upper = name.toUpperCase();
  if (IGNORED.has(upper)) return false;
  if (PUBLISH_SUFFIXES.some((s) => upper.endsWith(s))) return true;
  const parts = upper.split(/[^A-Z0-9]+/).filter(Boolean);
  return parts.some((p) => PUBLISH_PARTS.includes(p));
}
