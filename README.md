# oldandroid-httpsTemplate

[日本語](日本語.md)

An app template that lets an Android 2.3 device (API 10) make modern HTTPS requests on its own:
TLS 1.2, SNI and up-to-date root certificates are all inside the app. No proxy server is needed.

- TLS 1.2 handshake by BouncyCastle instead of the Android system stack
- SNI, host name verification and certificate chain validation (RSA and ECDSA)
- OkHttp 2.7.5 on top, wrapped in one class: `Tls12HttpClient`
- A small test screen to try any URL
- Built and released by GitHub Actions, so no PC is required to get an APK

## Install

1. Download `oldandroid-httpsTemplate-v*-debug.apk` from the [Releases page](https://github.com/ahahanoda/oldandroid-httpsTemplate/releases).
   An old device may be unable to open GitHub itself; in that case download on another device and copy the file over.
2. On the device, allow installing apps from unknown sources (Settings > Applications).
3. Open the APK and install it.

The APK is signed with a debug key that CI creates anew on every run. To replace an installed copy
with one from a different build, uninstall the old one first.

## Using the test screen

The screen text is in Japanese.

1. Type a URL, or tap `example.com` / `github.com` to fill one in.
2. Tap `実行` (Run).
3. The result shows the final URL (after redirects), HTTP status, TLS version and HTTP protocol,
   cipher suite, elapsed time and the first 500 characters of the body.
   On failure it shows the full stack trace.

The first request also loads the root certificates, so it takes longer than later ones.

## Using it in code

Create one `Tls12HttpClient` and reuse it. Both creating it and making requests are slow or blocking,
so do them off the UI thread.

```java
// Throws IOException, GeneralSecurityException
Tls12HttpClient client = new Tls12HttpClient(context);

// Simple GET: returns status, TLS details and the first N characters of the body
Tls12HttpClient.Result result = client.get("https://example.com", 500);

// Any other request: use OkHttp 2.x types and close the body yourself
Request request = new Request.Builder()
        .url("https://httpbin.org/post")
        .post(RequestBody.create(MediaType.parse("application/json"), "{}"))
        .build();
Response response = client.execute(request);
try {
    String body = response.body().string();
} finally {
    response.body().close();
}
```

`Result` fields: `url`, `code`, `message`, `httpProtocol`, `tlsProtocol`, `cipherSuite`,
`bodyPreview`, `elapsedMillis`.

Timeouts: connect 20 s, read 30 s, write 30 s. `get` sends `User-Agent: oldandroid-httpsTemplate/1.0`.
Plain `http://` URLs also work, without any encryption.

### Adding it to your own app

1. Copy the `bcshaded/` directory and add `':bcshaded'` to `settings.gradle`.
2. Add the Shadow plugin (`com.github.jengelman.gradle.plugins:shadow:5.2.0`) and the
   `gradlePluginPortal()` repository to the root `build.gradle`.
3. Add these dependencies to your app module:
   ```groovy
   implementation project(path: ':bcshaded', configuration: 'shadow')
   implementation 'com.squareup.okhttp:okhttp:2.7.5'
   ```
4. Copy the `net/` package, then change its package name and the `import ...R;` line in `Tls12HttpClient`.
5. Copy the rules in `app/proguard-rules.pro` and enable `minifyEnabled`.
6. Put `truststore.bks` in `res/raw/` and declare the `INTERNET` permission.

## How it works

```
Tls12HttpClient  (OkHttp 2.7.5, TLS 1.2 only)
  └ Tls12SocketFactory
      └ Tls12Socket          BouncyCastle TlsClientProtocol / DefaultTlsClient, sends SNI
          ├ BundledTrustManager   validates the chain against res/raw/truststore.bks
          ├ OkHostnameVerifier    checks the certificate matches the host
          └ Tls12Session          reports the handshake result to OkHttp
```

Offered cipher suites (all ECDHE, ECDSA and RSA variants): AES-128-GCM, ChaCha20-Poly1305,
AES-256-GCM and AES-128-CBC-SHA256.

SNI is not sent when the URL uses an IP address.

### Why BouncyCastle is renamed

Android 2.3 ships its own old `org.bouncycastle` classes and loads them in preference to the app's.
The `bcshaded` module therefore relocates the library to `io.github.ahahanoda.shaded.bc`.
Import that package name in your code.

### Why validation does not use the system classes

The platform on Android 2.3 cannot handle elliptic curve certificates or the current BKS keystore
format, so the bundled BouncyCastle loads the trust store and validates chains.

## Project layout

| Path | Contents |
|---|---|
| `app/src/main/java/.../MainActivity.java` | Test screen |
| `app/src/main/java/.../net/` | HTTPS implementation |
| `app/src/test/java/.../net/LiveHandshakeTest.java` | Connects to real sites during CI |
| `app/proguard-rules.pro` | Keep rules (shrinking only, no obfuscation) |
| `bcshaded/` | Renames the BouncyCastle packages |
| `.github/workflows/build.yml` | Build, checks and release |

## Versions

| Item | Version |
|---|---|
| Java source level | 7 |
| Build JDK | 8 (Temurin) |
| Gradle / Android Gradle Plugin | 5.6.4 / 3.5.4 |
| compileSdk / minSdk / targetSdk | 28 / 10 / 26 |
| OkHttp | 2.7.5 |
| BouncyCastle (`bcprov`, `bctls`, jdk15on) | 1.68 |

AndroidX, AppCompat and MultiDex are not used.

## Building

### GitHub Actions

A push to `main`, or a manual run (`workflow_dispatch`), does the following:

1. Installs the Android SDK, then switches to Java 8.
2. Generates `truststore.bks` (password `changeit`) from ISRG Root X1, DigiCert Global Root G2 and the
   [Mozilla root set published by curl](https://curl.se/docs/caextract.html).
3. Builds the debug APK.
4. Checks that there is a single DEX file and no un-renamed BouncyCastle classes.
5. Uploads the APK as the `app-debug` artifact.
6. Connects to `example.com` and `github.com` on the CI machine.
7. On `main`, if all of the above passed and no release exists for the current version, publishes one.

To publish a new release, raise `versionName` (and `versionCode`) in `app/build.gradle` and push.

### Locally

You need JDK 8, Android SDK `platforms;android-28` and `build-tools;28.0.3`, and `ANDROID_HOME`
(or `local.properties`) pointing to the SDK.

`truststore.bks` is not in the repository. Generate it first by running the script in the
`Generate truststore.bks` step of `.github/workflows/build.yml` with `bash` from the repository root
(written for Linux). Then:

```sh
./gradlew assembleDebug
```

The APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

Root certificates are fixed at build time. Rebuild to pick up changes.

## Troubleshooting

| Symptom | What to check |
|---|---|
| Certificate chain cannot be validated | The device date and time. If correct, the site's root is not in the trust store. |
| Host name does not match | The certificate was issued for another name. |
| Handshake fails | The server may require TLS 1.3 or offer none of the cipher suites above. |
| `NoClassDefFoundError` / `NoSuchMethodError` in BouncyCastle | An import uses `org.bouncycastle` instead of the renamed package, or a keep rule is missing. |
| Install fails over an existing copy | Uninstall the old app first (different debug key). |

## Limitations

- **Not yet confirmed on a physical device.** CI tests the HTTPS code on a desktop Java VM, not on Android.
- TLS 1.2 only; TLS 1.3-only servers cannot be reached.
- HTTP/1.1 only.
- Certificate revocation is not checked.
- No client certificate authentication.
- The released APK is a debug build.

## Third-party components

[OkHttp and Okio](https://square.github.io/okhttp/) (Apache License 2.0),
[BouncyCastle](https://www.bouncycastle.org/licence.html) (Bouncy Castle Licence),
Mozilla root certificates (MPL 2.0). This repository does not yet declare a license of its own.
