# Optional enterprise issuer-pinned JWT authentication

Set VERIOPS_OIDC_CONFIG_FILE to an operator-managed absolute JSON file, not
inside an analyzed repository. Install the enterprise extra. Existing opaque
API keys continue to work. The new verifier accepts only signed RS256 JWT
access tokens (typ at+jwt or application/at+jwt), with exact configured issuer,
single API audience, allowed client_id, required sub/iat/exp/jti, at most one
hour token lifetime, and a 30-second clock tolerance. ID tokens, remote key
URLs, unconfigured signing keys, unsupported algorithms and unknown subjects
are rejected. Token-supplied tenant and role claims are ignored.

The configuration object has issuer, audience, clients (array of client IDs),
keys (array of public RSA JWK objects with unique kid), and principals (array
of {subject, tenant_id, role} entries). Use only public JWKs, never private
keys. Roles are admin, qa, operator and viewer. Tenants must already exist in PostgreSQL. Principal mappings are
operator-controlled and loaded at process startup; remove mappings and
restart API replicas to revoke access, and rotate public keys through a
reviewed config rollout. An opt-in browser authorization-code/PKCE login is available; see the root README for VERIOPS_ENTERPRISE_SSO_CONFIG. There is no automatic discovery, live JWKS refresh, external IdP provisioning, or token introspection. Configure the
identity provider to issue compatible API access tokens and validate its
behavior in an authorized QA environment before production use. Do not
share bearer tokens or store them in logs. No external IdP was contacted by
the included synthetic RSA tests.
