# oldandroid-httpsTemplate

[日本語](日本語.md)

An app template for making HTTPS requests with TLS 1.2 and SNI on an Android 2.3.5 (API 10) device, with no external helper.

## Usage

Download `app-debug` from a GitHub Actions run and install the APK.

Call it from code like this (run it on a background thread and reuse the instance):

```java
Tls12HttpClient client = new Tls12HttpClient(context);
Tls12HttpClient.Result result = client.get("https://example.com", 500);
// For POST etc. use client.execute(request). The caller must close response.body().
```

## Layout

| Path | Contents |
|---|---|
| `app/.../MainActivity.java` | Test screen (its UI text is in Japanese) |
| `app/.../net/Tls12HttpClient.java` | Wrapper around OkHttp 2.7.5 |
| `app/.../net/Tls12SocketFactory.java`, `Tls12Socket.java` | TLS 1.2 + SNI using BouncyCastle |
| `app/.../net/BundledTrustManager.java` | Certificate validation against the bundled `truststore.bks` |
| `bcshaded/` | Module that renames the BouncyCastle packages |

## Notes

- **Renaming BouncyCastle is required.** Android 2.3 loads its own old `org.bouncycastle` classes first,
  so this project bundles the library as `io.github.ahahanoda.shaded.bc`. Import that package name in your code.
- `truststore.bks` is not stored in the repository; CI generates it. To build locally, first run the
  generation step in `.github/workflows/build.yml`.
- Certificate revocation is not checked. Validation fails if the device clock is wrong.
- Servers that only support TLS 1.3 cannot be reached.
