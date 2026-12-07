package cn.crossdesk.mobile;

import android.graphics.Color;
import android.graphics.Typeface;
import android.text.InputType;
import android.text.method.PasswordTransformationMethod;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.function.Consumer;

/** Native account flows and management pages. Secrets live only in this in-memory form state. */
final class AccountPages {
    private static final int INK = MobileUi.INK;
    private static final int SECONDARY = MobileUi.SECONDARY;
    private static final int BLUE = MobileUi.BLUE;
    private static final int RED = MobileUi.RED;
    private static final int GREEN = MobileUi.GREEN;
    private static final int CARD_RADIUS = 22;
    private static final long SEND_COOLDOWN_MS = 60_000;

    private final MainActivity activity;
    private final MobileUi ui;
    private final AccountSession session;
    private final ExecutorService io;
    private final android.os.Handler handler = new android.os.Handler(android.os.Looper.getMainLooper());

    private String mode = "login";
    private String email = "";
    private String password = "";
    private String code = "";
    private boolean challengeReady;
    private boolean busy;
    private long cooldownUntil;
    private String notice = "";
    private Runnable returnAction;
    private Runnable signedInAction;
    private Runnable cancelledAction;
    private Runnable accountBack;
    private TextView challengeAction;
    private TextView submitAction;
    private final Runnable cooldownTick = new Runnable() {
        @Override public void run() {
            if (challengeAction == null || challengeAction.getParent() == null) return;
            long remaining = Math.max(0, cooldownUntil - System.currentTimeMillis());
            challengeAction.setEnabled(remaining == 0 && !busy);
            challengeAction.setAlpha(remaining == 0 ? 1f : .55f);
            if (remaining > 0) {
                challengeAction.setText(L10n.format("重新发送验证码（{0} 秒）", (remaining + 999) / 1000));
                handler.postDelayed(this, 1000);
            } else {
                challengeAction.setText(L10n.tr(challengeReady ? "重新发送验证码" : "发送验证码"));
            }
        }
    };

    AccountPages(MainActivity activity, MobileUi ui, AccountSession session, ExecutorService io) {
        this.activity = activity;
        this.ui = ui;
        this.session = session;
        this.io = io;
    }

    void signIn(String initialEmail, Runnable back, Runnable signedIn, Runnable cancelled) {
        mode = "login";
        email = initialEmail == null ? "" : initialEmail;
        password = "";
        code = "";
        challengeReady = false;
        notice = "";
        Runnable origin = back == null ? () -> {} : back;
        returnAction = () -> {
            clearSecrets();
            if (cancelled != null) cancelled.run();
            else origin.run();
        };
        accountBack = back;
        signedInAction = signedIn;
        cancelledAction = cancelled;
        showSignIn();
    }

    void cancelFlowForTabChange() {
        if ("account-login".equals(activity.currentPage()) || "account-flow".equals(activity.currentPage())) {
            clearSecrets();
        }
    }

    void devices(Runnable back) {
        accountBack = back;
        if (!session.signedIn()) {
            signIn("", back, () -> devices(back), back);
            return;
        }
        showDevices(back);
        io.execute(() -> {
            try {
                session.reload();
                activity.runOnUi(() -> {
                    if ("account-devices".equals(activity.currentPage())) showDevices(back);
                });
            } catch (Exception error) {
                activity.runOnUi(() -> {
                    if ("account-devices".equals(activity.currentPage())) showDevices(back, message(error));
                });
            }
        });
    }

    void admin(Runnable back) {
        accountBack = back;
        if (!session.administrator()) {
            activity.showToast(L10n.tr("需要管理员权限"));
            return;
        }
        showAdmin(back, "");
        loadAdmin(back, 1);
    }

    void sessionChanged() {
        if (session.signedIn()) return;
        String page = activity.currentPage();
        if ("account-devices".equals(page) || "account-admin".equals(page)) {
            String savedEmail = email;
            signIn(savedEmail, accountBack == null ? () -> {} : accountBack,
                    signedInAction == null ? () -> {} : signedInAction,
                    cancelledAction == null ? () -> {} : cancelledAction);
            notice = L10n.tr("登录状态已失效，请重新登录。");
            showSignIn();
        }
    }

    private void showSignIn() {
        handler.removeCallbacks(cooldownTick);
        challengeAction = null;
        submitAction = null;
        challengeReady = false;
        LinearLayout body = activity.accountPage("account-login", L10n.tr("账号登录"), returnAction);
        intro(body, L10n.tr("欢迎回来"), L10n.tr("使用邮箱和密码登录。"));
        LinearLayout card = section(body, L10n.tr("邮箱登录"));
        EditText emailField = input(card, L10n.tr("邮箱地址"), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        emailField.setAutofillHints("emailAddress");
        emailField.setText(email);
        TextView emailError = errorLabel(card);
        EditText passwordField = input(card, L10n.tr("密码"), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        passwordField.setTransformationMethod(PasswordTransformationMethod.getInstance());
        passwordField.setAutofillHints("password");
        passwordField.setText(password);
        TextView passwordError = errorLabel(card);
        TextView status = errorLabel(card);
        status.setTextColor(notice.isEmpty() ? SECONDARY : BLUE);
        status.setText(notice);
        TextView submit = primary(card, L10n.tr("登录"), () -> {
            email = emailField.getText().toString().trim();
            password = passwordField.getText().toString();
            if (!validEmail(email)) {
                emailError.setText(L10n.tr("请输入有效的邮箱地址"));
                emailField.requestFocus();
                return;
            }
            if (password.isEmpty()) {
                passwordError.setText(L10n.tr("请输入密码"));
                passwordField.requestFocus();
                return;
            }
            setBusy(true, submitAction, challengeAction);
            status.setText(L10n.tr("正在登录…"));
            io.execute(() -> {
                try {
                    session.passwordLogin(email, password);
                    activity.runOnUi(() -> {
                        clearSecrets();
                        Runnable next = signedInAction;
                        if (next != null) next.run();
                        else returnAction.run();
                    });
                } catch (Exception error) {
                    activity.runOnUi(() -> {
                        setBusy(false, submitAction, challengeAction);
                        if ("account-login".equals(activity.currentPage())) {
                            status.setText(message(error));
                        }
                    });
                }
            });
        });
        submitAction = submit;
        link(card, L10n.tr("创建账号"), () -> startFlow("register", emailField.getText().toString().trim()));
        link(card, L10n.tr("忘记密码"), () -> startFlow("reset", emailField.getText().toString().trim()));
        if (!session.isConfigured()) {
            ui.gap(body, 12);
            LinearLayout setup = section(body, L10n.tr("账号服务"));
            helper(setup, L10n.tr("先设置自建账号服务地址，再开始登录。"));
            link(setup, L10n.tr("设置服务地址"), activity::showServiceAddressEditor);
        }
    }

    private void startFlow(String nextMode, String address) {
        clearSecrets();
        mode = nextMode;
        email = address;
        password = "";
        code = "";
        challengeReady = false;
        notice = "";
        showFlow();
    }

    private void showFlow() {
        handler.removeCallbacks(cooldownTick);
        challengeAction = null;
        submitAction = null;
        boolean registration = "register".equals(mode);
        boolean reset = "reset".equals(mode);
        String title = registration ? L10n.tr("创建账号") : L10n.tr("找回密码");
        LinearLayout body = activity.accountPage("account-flow", title, this::showSignIn);
        intro(body, L10n.tr("验证邮箱"),
                registration ? L10n.tr("收到验证码后，设置密码即可完成注册。") : L10n.tr("输入邮箱验证码后，即可设置新密码。"));
        LinearLayout card = section(body, "");
        EditText emailField = input(card, L10n.tr("邮箱地址"), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        emailField.setAutofillHints("emailAddress");
        emailField.setText(email);
        if (challengeReady) emailField.setEnabled(false);
        TextView emailError = errorLabel(card);
        EditText codeField = null;
        EditText passwordField = null;
        TextView codeErrorLocal = null;
        TextView passwordError = null;
        if (challengeReady) {
            helper(card, L10n.tr("验证码已发送到此邮箱，有效期 5 分钟。"));
            codeField = input(card, L10n.tr("6 位邮箱验证码"), InputType.TYPE_CLASS_NUMBER);
            codeField.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(6)});
            codeField.setAutofillHints("sms-otp");
            codeField.setText(code);
            codeErrorLocal = errorLabel(card);
            challengeAction = action(card, L10n.tr("重新发送验证码"), BLUE, () -> {});
            passwordField = input(card, registration ? L10n.tr("设置密码") : L10n.tr("新密码"), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            passwordField.setTransformationMethod(PasswordTransformationMethod.getInstance());
            passwordField.setAutofillHints("newPassword");
            passwordField.setText(password);
            passwordError = errorLabel(card);
            helper(card, L10n.tr("密码至少 10 个字符，最多 240 字节。"));
        }
        final EditText finalCode = codeField;
        final EditText finalPassword = passwordField;
        final TextView finalCodeError = codeErrorLocal;
        final TextView finalPasswordError = passwordError;
        if (challengeReady) {
            challengeAction.setOnClickListener(view -> requestFlowCode(emailField, emailError, finalCode, finalPassword));
            updateCooldown();
        }
        TextView status = errorLabel(card);
        status.setTextColor(notice.isEmpty() ? SECONDARY : BLUE);
        status.setText(notice);
        TextView submit = primary(card, challengeReady ? title : L10n.tr("发送验证码"), () -> {
            email = emailField.getText().toString().trim();
            if (!validEmail(email)) {
                emailError.setText(L10n.tr("请输入有效的邮箱地址"));
                emailField.requestFocus();
                return;
            }
            if (!challengeReady) {
                requestFlowCode(emailField, emailError, null, null);
                return;
            }
            code = finalCode.getText().toString().trim();
            password = finalPassword.getText().toString();
            if (!code.matches("[0-9]{6}")) {
                finalCodeError.setText(L10n.tr("请输入 6 位验证码"));
                finalCode.requestFocus();
                return;
            }
            int bytes = password.getBytes(StandardCharsets.UTF_8).length;
            if (password.length() < 10) {
                finalPasswordError.setText(L10n.tr("密码至少需要 10 个字符"));
                finalPassword.requestFocus();
                return;
            }
            if (bytes > 240) {
                finalPasswordError.setText(L10n.tr("密码不能超过 240 字节"));
                finalPassword.requestFocus();
                return;
            }
            setBusy(true, submitAction, challengeAction);
            io.execute(() -> {
                try {
                    if (registration) session.finishRegistration(code, password);
                    else session.finishPasswordReset(code, password);
                    activity.runOnUi(() -> {
                        clearSecrets();
                        if (registration) {
                            if (signedInAction != null) signedInAction.run();
                            else returnAction.run();
                        } else {
                            mode = "login";
                            challengeReady = false;
                            notice = L10n.tr("密码已重置，请使用新密码登录。");
                            showSignIn();
                        }
                    });
                } catch (Exception error) {
                    activity.runOnUi(() -> {
                        setBusy(false, submitAction, challengeAction);
                        if (!"account-flow".equals(activity.currentPage())) return;
                        if (isChallengeError(error)) finalCodeError.setText(message(error));
                        else if (isPasswordError(error)) finalPasswordError.setText(message(error));
                        else status.setText(message(error));
                    });
                }
            });
        });
        submitAction = submit;
        if (challengeReady) link(card, L10n.tr("更换邮箱"), () -> {
            String currentEmail = emailField.getText().toString().trim();
            clearSecrets();
            email = currentEmail;
            showFlow();
        });
        link(card, L10n.tr("返回登录"), this::showSignIn);
    }

    private void requestFlowCode(EditText emailField, TextView emailError, EditText codeField, EditText passwordField) {
        email = emailField.getText().toString().trim();
        if (!validEmail(email)) {
            emailError.setText(L10n.tr("请输入有效的邮箱地址"));
            emailField.requestFocus();
            return;
        }
        if (codeField != null) code = codeField.getText().toString();
        if (passwordField != null) password = passwordField.getText().toString();
        String requestMode = mode;
        setBusy(true, submitAction, challengeAction);
        io.execute(() -> {
            try {
                JSONObject response = "register".equals(requestMode)
                        ? session.startRegistration(email) : session.startPasswordReset(email);
                activity.runOnUi(() -> {
                    challengeReady = true;
                    cooldownUntil = System.currentTimeMillis() + SEND_COOLDOWN_MS;
                    notice = L10n.tr("验证码已发送，请检查邮箱。");
                    setBusy(false, submitAction, challengeAction);
                    showFlow();
                });
            } catch (Exception error) {
                activity.runOnUi(() -> {
                    setBusy(false, submitAction, challengeAction);
                    if ("account-flow".equals(activity.currentPage())) emailError.setText(message(error));
                });
            }
        });
    }

    private void showDevices(Runnable back) { showDevices(back, ""); }

    private void showDevices(Runnable back, String loadError) {
        if (!session.signedIn()) {
            signIn(email, back, () -> devices(back), back);
            return;
        }
        LinearLayout body = activity.accountPage("account-devices", L10n.tr("登录设备"), back);
        intro(body, L10n.tr("已登录设备"), session.accountEmail());
        List<JSONObject> devices = session.devices();
        if (devices.isEmpty()) {
            LinearLayout empty = section(body, L10n.tr("设备列表"));
            helper(empty, L10n.tr("这个账号还没有登录设备。"));
        }
        for (JSONObject device : devices) {
            LinearLayout card = section(body, device.optString("name", device.optString("platform", L10n.tr("客户端"))));
            String platform = device.optString("platform");
            TextView metadata = helper(card, activity.displayPlatform(platform)
                    + (device.optBoolean("current") ? "  ·  " + L10n.tr("当前设备") : ""));
            metadata.setPadding(ui.dp(16), ui.dp(4), ui.dp(16), ui.dp(8));
            JSONArray hosts = device.optJSONArray("hosts");
            if (hosts != null) {
                for (int i = 0; i < hosts.length(); i++) {
                    JSONObject host = hosts.optJSONObject(i);
                    if (host == null) continue;
                    String id = host.optString("id");
                    if (id.isEmpty()) continue;
                    ui.divider(card);
                    LinearLayout hostRow = ui.row();
                    hostRow.setPadding(ui.dp(16), ui.dp(12), ui.dp(16), ui.dp(4));
                    TextView hostId = text(id, 16, true);
                    hostId.setTypeface(Typeface.create("monospace", Typeface.NORMAL));
                    hostRow.addView(hostId, new LinearLayout.LayoutParams(0, -2, 1));
                    TextView status = text(host.optBoolean("online") ? L10n.tr("在线") : L10n.tr("离线"), 12, true);
                    status.setTextColor(host.optBoolean("online") ? GREEN : SECONDARY);
                    hostRow.addView(status);
                    card.addView(hostRow);
                    link(card, L10n.tr("连接这台电脑"), "", () -> {
                        back.run();
                        activity.withNetworkConsent(() -> activity.connectFromAccountPage(id));
                    });
                }
            }
            ui.divider(card);
            link(card, device.optBoolean("current") ? L10n.tr("当前登录设备") : L10n.tr("移除此设备"), "", () -> {
                if (device.optBoolean("current")) return;
                String id = device.optString("installationId");
                activity.showConfirmation(L10n.tr("移除登录设备？"), L10n.tr("此设备将立即退出账号，正在进行的远程会话也会断开。"),
                        L10n.tr("移除设备"), () -> removeDevice(id, back));
            });
        }
        if (!loadError.isEmpty()) {
            LinearLayout errorCard = section(body, L10n.tr("刷新失败"));
            TextView message = helper(errorCard, loadError);
            message.setTextColor(RED);
            link(errorCard, L10n.tr("重试"), "", () -> devices(back));
        }
        LinearLayout footer = section(body, L10n.tr("账号"));
        link(footer, L10n.tr("账号与注册权限"), "", () -> admin(back));
        link(footer, L10n.tr("退出登录"), "", () -> activity.showConfirmation(L10n.tr("退出登录？"),
                L10n.tr("退出后需要重新验证邮箱才能连接账号设备。"), L10n.tr("退出登录"), activity::logoutAccount));
    }

    private void removeDevice(String id, Runnable back) {
        io.execute(() -> {
            try {
                session.removeInstallation(id);
                activity.runOnUi(() -> {
                    if (session.signedIn()) showDevices(back);
                    else signIn(email, back, () -> devices(back), back);
                });
            } catch (Exception error) {
                activity.runOnUi(() -> {
                    activity.showToast(message(error));
                    if ("account-devices".equals(activity.currentPage())) showDevices(back);
                });
            }
        });
    }

    void serviceAddress(String current, Runnable back, Consumer<String> save) {
        LinearLayout body = activity.accountPage("account-service-address", L10n.tr("账号服务地址"), back);
        intro(body, L10n.tr("连接自建账号服务"), L10n.tr("使用部署时配置的 HTTPS 账号服务地址。"));
        LinearLayout card = section(body, L10n.tr("服务地址"));
        EditText field = input(card, "https://accounts.example.com", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        field.setSingleLine(true);
        field.setText(current);
        TextView error = errorLabel(card);
        helper(card, L10n.tr("必须使用 HTTPS，且不能包含账号、密码、查询参数或片段。"));
        primary(card, L10n.tr("保存服务地址"), () -> {
            String value = AccountSession.normalizeServiceUrl(field.getText().toString());
            if (value.isEmpty()) {
                error.setText(L10n.tr("请输入有效的 HTTPS 地址"));
                field.requestFocus();
                return;
            }
            save.accept(value);
            back.run();
        });
    }

    private void showAdmin(Runnable back, String loadError) {
        if (!session.administrator()) {
            activity.showToast(L10n.tr("需要管理员权限"));
            return;
        }
        LinearLayout body = activity.accountPage("account-admin", L10n.tr("账号管理"), back);
        intro(body, L10n.tr("账号管理"), L10n.tr("管理注册许可和账号中继权限。"));
        if (!loadError.isEmpty()) {
            LinearLayout errorCard = section(body, L10n.tr("服务暂不可用"));
            TextView error = helper(errorCard, loadError);error.setTextColor(RED);
            link(errorCard, L10n.tr("重试"), "", () -> loadAdmin(back, Math.max(1, session.adminPage())));
        }
        LinearLayout accounts = section(body, L10n.tr("账号列表"));
        List<JSONObject> rows = session.accounts();
        if (rows.isEmpty()) helper(accounts, L10n.tr("没有可显示的账号。"));
        for (JSONObject row : rows) {
            String accountId = row.optString("accountId");
            LinearLayout item = section(accounts, "");
            TextView emailLabel = text(row.optString("email"), 15, true);
            emailLabel.setPadding(ui.dp(14), ui.dp(12), ui.dp(14), ui.dp(4));
            item.addView(emailLabel);
            TextView flags = helper(item, row.optBoolean("disabled") ? L10n.tr("账号已禁用") : L10n.tr("账号正常"));
            flags.setTextColor(row.optBoolean("disabled") ? RED : GREEN);
            boolean turn = row.optBoolean("turnAccess");
            link(item, turn ? L10n.tr("关闭 TURN 中继") : L10n.tr("启用 TURN 中继"), "", () -> setTurn(accountId, !turn, back));
            if (!row.optBoolean("disabled")) link(item, L10n.tr("禁用账号"), "", () -> activity.showConfirmation(
                    L10n.tr("禁用此账号？"), L10n.tr("该账号的登录设备将失去账号连接权限。"), L10n.tr("禁用账号"),
                    () -> disableAccount(accountId, back)));
        }
        LinearLayout paging = ui.row();paging.setPadding(ui.dp(12), ui.dp(8), ui.dp(12), ui.dp(8));accounts.addView(paging);
        int page = session.adminPage(), pages = session.adminPages();
        TextView previous = action(paging, L10n.tr("上一页"), page > 1 ? BLUE : SECONDARY, () -> loadAdmin(back, page - 1));
        previous.setEnabled(page > 1);
        TextView pageLabel = text(L10n.format("第 {0} / {1} 页", page, pages), 13, false);
        pageLabel.setGravity(Gravity.CENTER);paging.addView(pageLabel, new LinearLayout.LayoutParams(0, ui.dp(44), 1));
        TextView next = action(paging, L10n.tr("下一页"), page < pages ? BLUE : SECONDARY, () -> loadAdmin(back, page + 1));
        next.setEnabled(page < pages);

        LinearLayout allowlist = section(body, L10n.tr("注册白名单"));
        EditText allowedAddress = input(allowlist, L10n.tr("允许注册的邮箱"), InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        TextView allowError = errorLabel(allowlist);
        primary(allowlist, L10n.tr("添加到白名单"), () -> {
            String address = allowedAddress.getText().toString().trim();
            if (!validEmail(address)) { allowError.setText(L10n.tr("请输入有效的邮箱地址"));return; }
            changeAllowlist(address, true, back);
        });
        for (String address : session.registrationEmails()) {
            link(allowlist, address, L10n.tr("移除"), () -> activity.showConfirmation(
                    L10n.tr("移除注册白名单？"), address, L10n.tr("移除"),
                    () -> changeAllowlist(address, false, back)));
        }
    }

    private void loadAdmin(Runnable back, int page) {
        io.execute(() -> {
            try {
                session.loadAdminPage(page);
                activity.runOnUi(() -> { if ("account-admin".equals(activity.currentPage())) showAdmin(back, ""); });
            } catch (Exception error) {
                activity.runOnUi(() -> { if ("account-admin".equals(activity.currentPage())) showAdmin(back, message(error)); });
            }
        });
    }

    private void setTurn(String id, boolean enabled, Runnable back) {
        io.execute(() -> {
            try { session.setTurnAccess(id, enabled);activity.runOnUi(() -> showAdmin(back, "")); }
            catch (Exception error) { activity.runOnUi(() -> showAdmin(back, message(error))); }
        });
    }

    private void disableAccount(String id, Runnable back) {
        io.execute(() -> {
            try { session.disableAccount(id);activity.runOnUi(() -> showAdmin(back, "")); }
            catch (Exception error) { activity.runOnUi(() -> showAdmin(back, message(error))); }
        });
    }

    private void changeAllowlist(String address, boolean enabled, Runnable back) {
        io.execute(() -> {
            try {
                session.allowEmail(address, enabled);
                activity.runOnUi(() -> showAdmin(back, ""));
            } catch (Exception error) {
                activity.runOnUi(() -> showAdmin(back, message(error)));
            }
        });
    }

    private void updateCooldown() {
        if (challengeAction == null) return;
        handler.removeCallbacks(cooldownTick);
        cooldownTick.run();
    }

    private void setBusy(boolean value, TextView primary, TextView resend) {
        busy = value;
        if (primary != null) {
            primary.setEnabled(!value);
            primary.setAlpha(value ? .55f : 1f);
            if (value) primary.setText(L10n.tr("处理中…"));
        }
        if (resend != null) {
            resend.setEnabled(!value && System.currentTimeMillis() >= cooldownUntil);
            resend.setAlpha(value ? .55f : 1f);
        }
    }

    private LinearLayout section(LinearLayout parent, String title) {
        LinearLayout card = ui.column();
        card.setPadding(ui.dp(8), ui.dp(6), ui.dp(8), ui.dp(8));
        ui.card(card, CARD_RADIUS);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.bottomMargin = ui.dp(14);
        parent.addView(card, params);
        if (!title.isEmpty()) {
            TextView heading = text(title, 13, true);
            heading.setTextColor(SECONDARY);
            heading.setPadding(ui.dp(14), ui.dp(10), ui.dp(14), ui.dp(6));
            card.addView(heading);
        }
        return card;
    }

    private void intro(LinearLayout body, String heading, String subtitle) {
        TextView title = text(heading, 26, true);
        title.setPadding(ui.dp(4), ui.dp(10), ui.dp(4), ui.dp(6));
        body.addView(title);
        TextView detail = text(subtitle, 14, false);
        detail.setTextColor(SECONDARY);
        detail.setLineSpacing(ui.dp(3), 1f);
        detail.setPadding(ui.dp(4), 0, ui.dp(4), ui.dp(18));
        body.addView(detail);
    }

    private EditText input(LinearLayout parent, String hint, int type) {
        EditText field = activity.field(hint, type);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_YES);
        field.setPadding(ui.dp(14), 0, ui.dp(14), 0);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, ui.dp(52));
        params.setMargins(ui.dp(8), ui.dp(4), ui.dp(8), ui.dp(4));
        parent.addView(field, params);
        return field;
    }

    private TextView helper(LinearLayout parent, String value) {
        TextView label = text(value, 13, false);
        label.setTextColor(SECONDARY);
        label.setLineSpacing(ui.dp(3), 1f);
        label.setPadding(ui.dp(16), ui.dp(6), ui.dp(16), ui.dp(8));
        parent.addView(label);
        return label;
    }

    private TextView errorLabel(LinearLayout parent) {
        TextView label = text("", 12, false);
        label.setTextColor(RED);
        label.setPadding(ui.dp(16), ui.dp(2), ui.dp(16), ui.dp(4));
        parent.addView(label);
        return label;
    }

    private TextView text(String value, int size, boolean bold) { return ui.text(value, size, bold); }

    private TextView primary(LinearLayout parent, String title, Runnable click) {
        TextView button = ui.primary(title, click);
        button.setTag(title);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, ui.dp(50));
        params.setMargins(ui.dp(8), ui.dp(10), ui.dp(8), ui.dp(6));
        parent.addView(button, params);
        return button;
    }

    private TextView action(LinearLayout parent, String title, int color, Runnable click) {
        TextView button = ui.action(title, color, click);
        button.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, ui.dp(44));
        params.setMargins(ui.dp(8), ui.dp(4), ui.dp(8), ui.dp(4));
        parent.addView(button, params);
        return button;
    }

    private void link(LinearLayout parent, String label, Runnable click) {
        TextView link = ui.action(label, BLUE, click);
        link.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        link.setPadding(ui.dp(14), 0, ui.dp(14), 0);
        parent.addView(link, new LinearLayout.LayoutParams(-1, ui.dp(44)));
    }

    private void link(LinearLayout parent, String title, String detail, Runnable click) {
        LinearLayout item = ui.row();
        item.setPadding(ui.dp(14), ui.dp(12), ui.dp(12), ui.dp(12));
        TextView label = text(title, 15, false);
        item.addView(label, new LinearLayout.LayoutParams(0, -2, 1));
        TextView value = text(detail, 13, false);
        value.setTextColor(SECONDARY);
        item.addView(value);
        TextView chevron = text("›", 20, false);
        chevron.setTextColor(SECONDARY);
        item.addView(chevron);
        item.setContentDescription(title + (detail.isEmpty() ? "" : " · " + detail));
        item.setClickable(true);
        item.setFocusable(true);
        item.setOnClickListener(view -> click.run());
        parent.addView(item, new LinearLayout.LayoutParams(-1, ui.dp(48)));
    }

    private boolean validEmail(String address) {
        return android.util.Patterns.EMAIL_ADDRESS.matcher(address).matches() && address.length() <= 254;
    }

    private boolean isChallengeError(Exception error) {
        if (!(error instanceof AccountSession.ApiFailure)) return false;
        String code = ((AccountSession.ApiFailure) error).code;
        return code.startsWith("challenge_") || "invalid_code".equals(code);
    }

    private boolean isPasswordError(Exception error) {
        return error instanceof AccountSession.ApiFailure
                && "invalid_password".equals(((AccountSession.ApiFailure) error).code);
    }

    private String message(Exception error) {
        if (error instanceof AccountSession.ApiFailure) {
            AccountSession.ApiFailure failure = (AccountSession.ApiFailure) error;
            switch (failure.code) {
                case "credentials_invalid": return L10n.tr("邮箱或密码不正确，请检查后重试。");
                case "challenge_invalid": return L10n.tr("验证码无效或已过期，请重新发送。");
                case "email_cooldown": return L10n.tr("发送过于频繁，请等待 60 秒后重试。");
                case "registration_not_allowed": return L10n.tr("该邮箱尚未加入注册白名单，请联系管理员。");
                case "account_service_unconfigured": return L10n.tr("请先设置自建账号服务地址。");
                case "invalid_password": return L10n.tr("密码至少 10 个字符，最多 240 字节。");
                default:
                    if (failure.status >= 500) return L10n.tr("账号服务暂时不可用，输入内容已保留，请稍后重试。");
                    return failure.getMessage() == null ? L10n.tr("请求失败，请检查输入后重试。") : failure.getMessage();
            }
        }
        return L10n.tr("账号服务暂时不可用，输入内容已保留，请稍后重试。");
    }

    private void clearSecrets() {
        password = "";
        code = "";
        challengeReady = false;
        cooldownUntil = 0;
        handler.removeCallbacks(cooldownTick);
    }
}
