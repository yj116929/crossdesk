package cn.crossdesk.mobile;

import android.app.Application;

/** Initialize localization before any activity, background service or model. */
public final class CrossDeskApplication extends Application {
    private AccountSession accountSession;
    @Override public void onCreate() {
        super.onCreate();
        L10n.initialize(this);
    }
    synchronized AccountSession accountSession(AccountSession.Listener listener) {
        if (accountSession == null) accountSession = new AccountSession(this, listener);
        else accountSession.setListener(listener);
        return accountSession;
    }
}
