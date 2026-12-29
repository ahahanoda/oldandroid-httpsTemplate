# oldandroid-httpsTemplate

Android 2.3.5 (API 10) の端末単体で、TLS 1.2 + SNI の HTTPS 通信を行うアプリのひな形です。

## 使い方

GitHub Actions の実行結果から `app-debug` をダウンロードしてインストールします。

コードからは次のように呼びます（バックグラウンドスレッドで実行し、インスタンスは使い回します）。

```java
Tls12HttpClient client = new Tls12HttpClient(context);
Tls12HttpClient.Result result = client.get("https://example.com", 500);
// POST などは client.execute(request)。response.body() は呼び出し側で閉じる
```

## 構成

| 場所 | 内容 |
|---|---|
| `app/.../MainActivity.java` | テスト画面 |
| `app/.../net/Tls12HttpClient.java` | OkHttp 2.7.5 のラッパー |
| `app/.../net/Tls12SocketFactory.java`, `Tls12Socket.java` | BouncyCastle による TLS 1.2 + SNI |
| `app/.../net/BundledTrustManager.java` | 内蔵 `truststore.bks` による証明書検証 |
| `bcshaded/` | BouncyCastle のパッケージ名を変更するモジュール |

## 注意点

- **BouncyCastle の名前変更は必須です。** Android 2.3 は本体の古い `org.bouncycastle` を優先して読み込むため、
  `io.github.ahahanoda.shaded.bc` に変更して同梱しています。コードでもこの名前を import します。
- `truststore.bks` はリポジトリに含めず、CI が生成します。ローカルでビルドする場合は
  `.github/workflows/build.yml` の生成手順を先に実行してください。
- 証明書の失効確認はしていません。端末の日付がずれていると検証に失敗します。
- TLS 1.3 にしか対応していないサーバーには接続できません。
