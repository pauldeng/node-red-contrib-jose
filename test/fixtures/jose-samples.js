"use strict";
// Public samples from jose's own documentation and tests (panva/jose, MIT). Never use these keys for real data.

module.exports = {
  // The secret is used as UTF-8 text, not decoded from hex.
  hs256: {
    // https://github.com/panva/jose/blob/v6.3.1/src/jwt/verify.ts#L93-L95
    secret: "cc7e0d44fd473002f1c42167459001140ec6389b7353f8088f4d9a95f2f596f2",
    // https://github.com/panva/jose/blob/v6.3.1/src/jwt/verify.ts#L96-L97
    token:
      "eyJhbGciOiJIUzI1NiJ9.eyJ1cm46ZXhhbXBsZTpjbGFpbSI6dHJ1ZSwiaWF0IjoxNjY5MDU2MjMxLCJpc3MiOiJ1cm46ZXhhbXBsZTppc3N1ZXIiLCJhdWQiOiJ1cm46ZXhhbXBsZTphdWRpZW5jZSJ9.C4iSlLfAUMBq--wnC6VqD9gEOhwpRZpoRarE0m7KEnI",
    // The claims inside that token, in its order. The same names as in jose's SignJWT sample:
    // https://github.com/panva/jose/blob/v6.3.1/src/jwt/sign.ts#L26-L38
    claims: {
      "urn:example:claim": true,
      iat: 1669056231,
      iss: "urn:example:issuer",
      aud: "urn:example:audience",
    },
    issuer: "urn:example:issuer",
    audience: "urn:example:audience",
  },
};
