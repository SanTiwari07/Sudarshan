package com.sudarshan.kyctest;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.view.View;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.widget.*;
import java.util.*;

/**
 * Harmless form used to measure the sandbox's auto-fill. No permissions, no
 * network. Every submit logs what was received under the KYCTEST tag; a page
 * only advances once all its fields are filled, as a real KYC form would.
 */
public class MainActivity extends Activity {
    static final int T = InputType.TYPE_CLASS_TEXT, N = InputType.TYPE_CLASS_NUMBER;
    static final int P = T | InputType.TYPE_TEXT_VARIATION_PASSWORD;
    // Page 1: hint only. Page 2: caption above, no hint. Page 3: web form.
    static final Object[][] PAGE1 = {
        {"Full Name", T}, {"Mother's Name", T}, {"Father\u2019s / Husband\u2019s Name", T},
        {"Date of Birth (DD/MM/YYYY)", InputType.TYPE_CLASS_DATETIME}, {"Mobile Number", InputType.TYPE_CLASS_PHONE},
        {"E-mail", T | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS},
        {"Aadhaar Number", N}, {"PAN Number", T}};
    static final Object[][] PAGE2 = {
        {"Flat / House No", T}, {"Street", T}, {"Landmark", T}, {"City", T}, {"District", T}, {"State", T},
        {"PIN Code", N}, {"Occupation", T}, {"Annual Income", N}, {"Name of Mother", T}, {"Nominee Name", T}};
    static final String[] PAGE3 = {"Account Holder Name", "Bank Name", "Account Number", "IFSC Code", "Debit Card Number",
        "Expiry (MM/YY)", "CVV", "ATM PIN", "Customer ID", "Password"};

    @Override public void onCreate(Bundle b) { super.onCreate(b); show(1); }

    void show(int page) {
        if (page == 3) { web(); return; }
        final Object[][] fields = page == 1 ? PAGE1 : PAGE2;
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(48, 48, 48, 48);
        TextView title = new TextView(this);
        title.setText(page == 1 ? "KYC Details" : "Address Details"); title.setTextSize(22);
        col.addView(title);
        final List<EditText> boxes = new ArrayList<>();
        for (Object[] f : fields) {
            if (page == 2) { TextView l = new TextView(this); l.setText((String) f[0]); col.addView(l); }
            EditText e = new EditText(this);
            if (page == 1) e.setHint((String) f[0]);
            e.setInputType((Integer) f[1]); e.setSingleLine(true);
            col.addView(e, new LinearLayout.LayoutParams(-1, 190));
            boxes.add(e);
        }
        final CheckBox terms = new CheckBox(this);
        terms.setText("I agree to the terms"); col.addView(terms);
        final TextView err = new TextView(this); col.addView(err);
        Button go = new Button(this); go.setText("Continue"); col.addView(go);
        go.setOnClickListener(v -> {
            StringBuilder missing = new StringBuilder();
            for (int i = 0; i < fields.length; i++) {
                String s = boxes.get(i).getText().toString();
                Log.i("KYCTEST", "page" + page + "|" + fields[i][0] + "|" + s);
                if (s.trim().isEmpty()) { missing.append(fields[i][0]).append(", "); boxes.get(i).setError("Required"); }
            }
            Log.i("KYCTEST", "page" + page + "|TERMS|" + terms.isChecked());
            if (missing.length() > 0) { err.setText("Please fill: " + missing); return; }
            if (!terms.isChecked()) { err.setText("Please accept the terms"); return; }
            show(page + 1);
        });
        ScrollView s = new ScrollView(this); s.addView(col); setContentView(s);
    }

    void web() {
        StringBuilder h = new StringBuilder("<meta name=viewport content='width=device-width'><h2>Bank Details</h2><form onsubmit='return go()'>");
        for (int i = 0; i < PAGE3.length; i++)
            h.append("<label for=f").append(i).append(">").append(PAGE3[i]).append("</label><br><input id=f").append(i)
             .append(PAGE3[i].equals("Password") ? " type=password" : "").append(" style='width:90%;height:36px'><br>");
        h.append("<button type=submit>Submit</button></form><script>function go(){var all=1;for(var i=0;i<").append(PAGE3.length)
         .append(";i++){var v=document.getElementById('f'+i).value;K.log(i,v);if(!v)all=0;}if(all){K.done();}return false;}</script>");
        WebView w = new WebView(this);
        w.getSettings().setJavaScriptEnabled(true);
        w.addJavascriptInterface(new Object() {
            @JavascriptInterface public void log(int i, String v) { Log.i("KYCTEST", "page3|" + PAGE3[i] + "|" + v); }
            @JavascriptInterface public void done() { runOnUiThread(() -> { TextView t = new TextView(MainActivity.this);
                t.setText("Application submitted. Thank you."); t.setTextSize(24); setContentView((View) t); Log.i("KYCTEST", "DONE"); }); }
        }, "K");
        w.loadDataWithBaseURL("https://localhost/", h.toString(), "text/html", "utf-8", null);
        setContentView(w);
    }
}
