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
  // https://github.com/panva/jose/blob/v6.3.1/src/jwt/decrypt.ts#L89-L104
  dir: {
    // base64url text of 64 bytes
    // https://github.com/panva/jose/blob/v6.3.1/src/jwt/decrypt.ts#L90-L92
    secret: "3rVRnHfh65XAlc_Zo_vh4QHqibhiV2j6oliDhTquR6BXawLj96iZFOEJ070byJsGokW-n-O_hUXj4vJTsyzhcA",
    // https://github.com/panva/jose/blob/v6.3.1/src/jwt/decrypt.ts#L93-L94
    token:
      "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIn0..iqbhbzt1evf9YaBrBpxjNw.ou0by_2AifDXwoWu8bN5n5JcdLUKv4t-yW1IQlRvORkd-KcWuu0vJUT0QWwa0E0aVwstwwfp6gu7dZCfej8w1g9MAUavc-Quyc5hPM9kR_UFhok5a_aB_LA-0Pxq20vzHDFDNe29wAYWOEacZsVSHQ.Q6z5xYTbfZIXb9MASH2Veu6QGo2n-O2btINepLf4DPM",
    // The claims inside that token.
    claims: {
      "urn:example:claim": true,
      iat: 1669055989,
      iss: "urn:example:issuer",
      aud: "urn:example:audience",
    },
  },
  // https://github.com/panva/jose/blob/v6.3.1/tap/fixtures.ts#L140-L168
  rsa: {
    pkcs8:
      "-----BEGIN PRIVATE KEY-----\n" +
      "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDAg2iTqkTvafyv\n" +
      "Lc/oQhH7gH2gma50Ar9D2YqRsbt5mWc/Y2+fkWroiFuwuf7KBP0478/NPbdR2TGe\n" +
      "MXwNSBK3t9VK1DjTPj+UdVI9UhB54OQwv0+Km7XNTHpGrB5Rl1eeg3QkU0z3eJR8\n" +
      "kS8S6RjGtYB4VWtEvYNTYTwNKuUlTII75zY1o7dgWwV2jBbym+IwCc6zf1Vk16aJ\n" +
      "C1P4Ph+Djx1FfluSvONpHKaFjttYZ6W2zQWGs1vonL5YydI/GqmjNtDQ4MjiQZBh\n" +
      "KsqJQ0sN+dJQBH6jkjgenZuQ6te3qUtxw27Q+k+SxUBbNMvIW2LHEL0A8rJQlIpD\n" +
      "vM2kqGrBAgMBAAECggEAB2Uk38NDKaU7ISmT2nqrQSuC5+fvZSJz4XHaWlVm+7lS\n" +
      "V4OE1q7Z2fve9c93Q6Bkb8r6gwpTX/AFcWu6NbJmkascpOa5FhhGjffhxFxCKMRk\n" +
      "T6ERt6PanHvLGKrk8UJsibjH/ds7UihOH+jd046jtoJjYHv7hmT3Rf0uttzGd6PD\n" +
      "MHaZfp8xCjbAYZUFqW91O0hw3x1ZESsWyAS353JIjePzK5JmY7T7jbd+t6/M+u8i\n" +
      "8+lv60Q8mvY0Np8iZadA3dFntIl0J4pwHGQGCC45mCAFIs6dgbVvyor7Eg82oDXH\n" +
      "H3oOXIwYDi64Aw91EqxF8CdEByIV3/GphBzikEtTDwKBgQDgSp5Z/hvoEn/u/QPB\n" +
      "r+mtK8NHKWiYD8hmlIM//UKrLbggU/V0HN2qbSBhss2rfFAmSGm1sFsLvE4+3hnP\n" +
      "Sf7Ak4c6QZ/fWbn4ZzgGJH19M4R0VG0RAnIt8+77sP1Rskf9vP/Ow5DD1MPOWVmn\n" +
      "Uf1fzsDOSSQx+qOKfELvj20nWwKBgQDburMT62XhXQdP/w8YjpgbaumFF97k8CtF\n" +
      "IWBGZqale97p3++C7kilkSg0btgZxP8nq1x3EXX34zZUR43KpM+XZf3Vtr5GOQAH\n" +
      "I5NxPifnv4zhor3Im3y6fwE8EE1yjjYaYOdvlmQLVTAmusdzxBKZOMMGa++Mlg1S\n" +
      "x5Z5i8KtEwKBgQCVEIKVhNC/OCxWhUmN3IANW1x5Wwfsp/CkXGeui39XjRcmRSaI\n" +
      "ePbJYaV3yQHvyrrp9o5q9j5MWmYWWj4FCkSJcIMbMKo0Isn6UX9mdbIBF9AcEFA8\n" +
      "UcfYypo2JLb3KOm3tXi9zjPUMv+/kJqJHXCr0BlMAEhR/yXZ0CQcWtJMqQKBgAzH\n" +
      "20q5Un+9TYOVrmcbRDW0Dkkzjj96yMmIm3T824ycm+a2o9PV0FvxCYmjOOam0sCX\n" +
      "8xTp6xa0HKDiWJkE5R5FTHJ14rNq9Vl09EqN9vw/5A3rzWYxxRuD76pyuE6Ffxgh\n" +
      "stSGxuLx3Y8jJh7RtNM8vftNo+1lfPjnqxT+0CAJAoGBAMo2OBUr8v4fAV3G2Sat\n" +
      "ay6TIhAKiN8jGdsCvExyUnw9+8W4YpeT6w88zpbjP6pGgtWik0wJLBbMfH+QDhHj\n" +
      "wso1tPeTgUHt+/RIs0iAvxJwcgXZH5rPLuVTjiq2VCOiNNuEDIRbFgqHWgw6DYPs\n" +
      "Vxg/r4kbcaWpvWcVZ8i0QznY\n" +
      "-----END PRIVATE KEY-----\n",
  },
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L88-L95
  // https://github.com/panva/jose/blob/v6.3.1/test/jwks/remote.test.ts#L112-L118
  ec: {
    privateJwk: {
      crv: "P-256",
      x: "fqCXPnWs3sSfwztvwYU9SthmRdoT4WCXxS8eD8icF6U",
      y: "nP6GIc42c61hoKqPcZqkvzhzIJkBV3Jw3g8sGG7UeP8",
      d: "XikZvoy8ayRpOnuz7ont2DkgMxp_kmmg1EKcuIJWX_E",
      kty: "EC",
      kid: "a-5xuiQoRqlLBtec9jRpXoGTVOP10SGnj2Und0CHHxw",
    },
    publicJwks: {
      keys: [
        {
          crv: "P-256",
          x: "fqCXPnWs3sSfwztvwYU9SthmRdoT4WCXxS8eD8icF6U",
          y: "nP6GIc42c61hoKqPcZqkvzhzIJkBV3Jw3g8sGG7UeP8",
          kty: "EC",
          kid: "a-5xuiQoRqlLBtec9jRpXoGTVOP10SGnj2Und0CHHxw",
        },
      ],
    },
  },
};
