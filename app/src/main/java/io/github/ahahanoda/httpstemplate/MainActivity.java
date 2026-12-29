package io.github.ahahanoda.httpstemplate;

import android.app.Activity;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

import java.io.PrintWriter;
import java.io.StringWriter;

import io.github.ahahanoda.httpstemplate.net.Tls12HttpClient;

public class MainActivity extends Activity {

    private static final int PREVIEW_CHARS = 500;

    private EditText urlInput;
    private TextView resultView;
    private Button runButton;

    /** 証明書の読み込みは重いので、一度作ったら使い回す。 */
    private static Tls12HttpClient client;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        urlInput = (EditText) findViewById(R.id.url);
        resultView = (TextView) findViewById(R.id.result);
        runButton = (Button) findViewById(R.id.run);
        urlInput.setText("https://example.com");

        setPreset(R.id.preset_example, "https://example.com");
        setPreset(R.id.preset_github, "https://github.com");
        runButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runRequest(urlInput.getText().toString().trim());
            }
        });
    }

    private void setPreset(int buttonId, final String url) {
        findViewById(buttonId).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                urlInput.setText(url);
            }
        });
    }

    private void runRequest(final String url) {
        runButton.setEnabled(false);
        resultView.setText("接続中... " + url);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String text = fetch(url);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        resultView.setText(text);
                        runButton.setEnabled(true);
                    }
                });
            }
        }).start();
    }

    private String fetch(String url) {
        try {
            Tls12HttpClient.Result result = getClient().get(url, PREVIEW_CHARS);
            return "URL: " + result.url
                    + "\nステータス: " + result.code + " " + result.message
                    + "\nプロトコル: " + result.tlsProtocol + " / " + result.httpProtocol
                    + "\n暗号スイート: " + result.cipherSuite
                    + "\n所要時間: " + result.elapsedMillis + " ms"
                    + "\n\n" + result.bodyPreview;
        } catch (Throwable t) {
            StringWriter trace = new StringWriter();
            t.printStackTrace(new PrintWriter(trace, true));
            return trace.toString();
        }
    }

    private Tls12HttpClient getClient() throws Exception {
        synchronized (MainActivity.class) {
            if (client == null) {
                client = new Tls12HttpClient(getApplicationContext());
            }
            return client;
        }
    }
}
