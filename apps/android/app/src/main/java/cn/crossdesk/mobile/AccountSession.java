package cn.crossdesk.mobile;

import android.content.Context;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Account API session. Access tokens remain in memory and refresh tokens use Android Keystore. */
final class AccountSession {
    interface Listener {
        void changed();
        void revoked(String reason);
    }
    static final class ApiFailure extends Exception {
        final String code;
        final int status;
        ApiFailure(String code, String message, int status) { super(message); this.code=code; this.status=status; }
    }
    private final Context context;
    private final SecretStore secrets;
    private Listener listener;
    private volatile String serviceUrl="", installationId="", email="";
    private String refreshToken="", accessToken="", accountId="";
    private String challengeId="", challengePurpose="", pendingEmail="";
    private JSONObject signalLoginTemplate;
    private String signalFailureMessage="";
    private long expiresAt=0, lastEventId=0;
    private volatile boolean admin=false, relayAvailable=false, signedIn=false, revoked=false;
    // Publish replacement lists so rendering never waits for the account network lock.
    private volatile List<JSONObject> installations=Collections.emptyList(), accounts=Collections.emptyList();
    private volatile List<String> registrationEmails=Collections.emptyList();
    private volatile int adminPage=1, adminPages=1;

    AccountSession(Context context, Listener listener) {
        this.context=context.getApplicationContext(); this.secrets=new SecretStore(this.context); this.listener=listener;
    }
    synchronized void setListener(Listener value) { listener=value; }
    synchronized void configure(String value) {
        String next=normalizeServiceUrl(value);
        if (!serviceUrl.equals(next)) {
            clearMemory(); serviceUrl=next;
        }
    }

    static String normalizeServiceUrl(String value) {
        String next=value==null?"":value.trim().replaceAll("/+$", "");
        if (!next.isEmpty()) {
            Uri uri=Uri.parse(next);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost()==null || uri.getUserInfo()!=null || uri.getQuery()!=null || uri.getFragment()!=null || uri.getPort()>65535 || uri.getPort()==0 || next.matches(".*\\s.*")) next="";
        }
        return next;
    }
    boolean signedIn() { return signedIn && !revoked && !installationId.isEmpty(); }
    boolean isConfigured() { return !serviceUrl.isEmpty(); }
    boolean administrator() { return signedIn() && admin; }
    boolean revoked() { return revoked; }
    String accountEmail() { return email; }
    List<JSONObject> devices() { return new ArrayList<>(installations); }
    boolean ownsHostDevice(String hostId) {
        if (hostId == null || hostId.isEmpty()) return false;
        for (JSONObject installation : installations) {
            List<JSONObject> hosts = objects(installation.optJSONArray("hosts"));
            for (JSONObject host : hosts) {
                if (hostId.equals(host.optString("id"))) return true;
            }
        }
        return false;
    }
    List<String> registrationEmails() { return new ArrayList<>(registrationEmails); }
    List<JSONObject> accounts() { return new ArrayList<>(accounts); }
    int adminPage() { return adminPage; }
    int adminPages() { return adminPages; }
    boolean relayAvailable() { return relayAvailable; }
    synchronized String signalFailureMessage() { return signalFailureMessage; }
    synchronized void recordSignalFailure(Exception error) {
        signalLoginTemplate=null;
        signalFailureMessage=error instanceof ApiFailure
                ? error.getMessage() : "账号服务暂不可用，请检查网络后重试";
    }
    synchronized String signingKey() throws Exception {
        if(accountId.isEmpty())throw new ApiFailure("authentication_required","请先登录账号",401);
        return NativeSession.accountTrustKey(context,accountId);
    }

    synchronized void restore() throws Exception {
        if (serviceUrl.isEmpty() || signedIn()) return;
        String stored=secrets.get(credentialKey());
        if (stored.isEmpty()) return;
        refreshToken=stored;
        try {
            refresh();
            reload();
        } catch (ApiFailure error) {
            if (error.status==401 || isRevocation(error.code)) { clearCredentials(error.code); listener.changed(); }
            else throw error;
        }
    }
    synchronized JSONObject startRegistration(String address) throws Exception {
        pendingEmail=address.trim(); challengePurpose="register";
        JSONObject result=request("POST","/api/auth/register/start",null,new JSONObject().put("email",pendingEmail));
        challengeId=result.optString("challengeId"); return result;
    }
    synchronized JSONObject finishRegistration(String code,String password) throws Exception {
        requireChallenge("register");
        JSONObject result=request("POST","/api/auth/register/verify",null,new JSONObject()
                .put("challengeId",challengeId).put("code",code.trim()).put("password",password));
        completeAuthentication(result); challengeId=""; challengePurpose=""; return result;
    }
    synchronized JSONObject passwordLogin(String address,String password) throws Exception {
        pendingEmail=address.trim();
        JSONObject result=request("POST","/api/auth/password-login",null,new JSONObject()
                .put("email",pendingEmail).put("password",password));
        completeAuthentication(result); challengeId=""; challengePurpose=""; return result;
    }
    synchronized JSONObject startPasswordReset(String address) throws Exception {
        pendingEmail=address.trim(); challengePurpose="password-reset";
        JSONObject result=request("POST","/api/auth/password-reset/start",null,new JSONObject().put("email",pendingEmail));
        challengeId=result.optString("challengeId"); return result;
    }
    synchronized JSONObject finishPasswordReset(String code,String password) throws Exception {
        requireChallenge("password-reset");
        JSONObject result=request("POST","/api/auth/password-reset/complete",null,new JSONObject()
                .put("challengeId",challengeId).put("code",code.trim()).put("password",password));
        challengeId=""; challengePurpose=""; clearCredentials("password_reset"); listener.revoked("密码已重置，请重新登录"); return result;
    }
    private void requireChallenge(String purpose) throws ApiFailure {
        if (!purpose.equals(challengePurpose) || challengeId.isEmpty()) throw new ApiFailure("challenge_invalid","请先申请邮箱验证码",400);
    }
    private void completeAuthentication(JSONObject response) throws Exception {
        String nextRefresh=response.optString("refreshToken"), nextAccess=response.optString("accessToken");
        JSONObject user=response.optJSONObject("user");
        if (nextRefresh.isEmpty() || nextAccess.isEmpty() || user==null || user.optString("id").isEmpty())
            throw new ApiFailure("session_invalid","账号服务未返回有效会话",502);
        String nextAccount=user.optString("id");
        if (!accountId.isEmpty() && !accountId.equals(nextAccount)) clearDirectory();
        refreshToken=nextRefresh; accessToken=nextAccess; expiresAt=response.optLong("expiresAt");
        accountId=nextAccount; email=user.optString("email"); admin=user.optBoolean("admin");
        installationId=response.optString("installationId"); signedIn=true; revoked=false;
        secrets.put(credentialKey(),refreshToken);
        if (installationId.isEmpty()) bindInstallation();
        reload(); listener.changed();
    }
    private void bindInstallation() throws Exception {
        JSONObject info=NativeSession.accountTrustInfo(context,accountId);
        JSONObject pairing=new JSONObject(info.getString("pairing"));
        String publicKey=pairing.getString("public_key");
        JSONObject body=new JSONObject().put("clientType","android").put("name","PerchDesk Android")
                .put("platform","android").put("publicKey",publicKey);
        JSONObject challenge=authRequest("POST","/api/devices/challenge",body);
        String signature=NativeSession.signAccountTranscript(context,accountId,challenge.getString("transcript"));
        JSONObject completed=authRequest("POST","/api/devices/complete",new JSONObject()
                .put("challengeId",challenge.getString("challengeId")).put("signature",signature));
        installationId=completed.getJSONObject("installation").getString("installationId");
    }
    synchronized void reload() throws Exception {
        requireSession();
        JSONObject me=authRequest("GET","/api/me",null);
        JSONObject user=me.optJSONObject("user");
        if(user!=null){accountId=user.optString("id",accountId);email=user.optString("email",email);admin=user.optBoolean("admin");}
        installationId=me.optString("installationId",installationId); relayAvailable=me.optBoolean("relayAvailable");
        JSONObject directory=authRequest("GET","/api/devices",null); installations=objects(directory.optJSONArray("installations"));
        signedIn=!installationId.isEmpty(); revoked=false; listener.changed();
    }
    synchronized void pollRevocations() throws Exception {
        if(!signedIn()) return;
        JSONObject result=authRequest("GET","/api/devices/events?afterEventId="+lastEventId+"&limit=100",null);
        JSONArray events=result.optJSONArray("events"); boolean reload=false;
        if(events!=null) for(int i=0;i<events.length();i++){
            JSONObject event=events.optJSONObject(i); if(event==null)continue;
            lastEventId=Math.max(lastEventId,event.optLong("eventId"));
            if(installationId.equals(event.optString("installationId")) && "revoked".equals(event.optString("eventType"))){
                clearCredentials("installation_revoked"); listener.revoked("设备已从账号移除"); return;
            }
            reload=true;
        }
        if(reload) reload();
    }
    synchronized void removeInstallation(String id) throws Exception {
        authRequest("DELETE","/api/devices/"+Uri.encode(id),null);
        if(id.equals(installationId)){clearCredentials("installation_revoked");listener.revoked("设备已从账号移除");}
        else reload();
    }
    synchronized void loadAdminPage(int page) throws Exception {
        ensureAccess(); if(!admin)throw new ApiFailure("admin_required","需要管理员权限",403);
        JSONObject accountPage=authRequest("GET","/api/admin/accounts?page="+Math.max(1,page)+"&pageSize=20",null);
        JSONObject whitelist=authRequest("GET","/api/admin/registration-emails",null);
        accounts=objects(accountPage.optJSONArray("accounts"));
        registrationEmails=strings(whitelist.optJSONArray("emails"));
        adminPage=accountPage.optInt("page",1); adminPages=Math.max(1,accountPage.optInt("pages",1)); listener.changed();
    }
    synchronized void allowEmail(String address,boolean enabled) throws Exception {
        authRequest(enabled?"POST":"DELETE","/api/admin/registration-emails",new JSONObject().put("email",address.trim())); loadAdminPage(adminPage);
    }
    synchronized void setTurnAccess(String id,boolean enabled) throws Exception {
        authRequest("PUT","/api/admin/accounts/"+Uri.encode(id)+"/turn-access",new JSONObject().put("enabled",enabled)); loadAdminPage(adminPage);
    }
    synchronized void disableAccount(String id) throws Exception {
        authRequest("POST","/api/admin/accounts/"+Uri.encode(id)+"/disable",new JSONObject()); loadAdminPage(adminPage);
    }
    synchronized void logout() {
        try { if(!accessToken.isEmpty()) authRequest("POST","/api/auth/logout",new JSONObject()); } catch(Exception ignored){}
        clearCredentials("signed_out"); listener.changed();
    }
    private void ensureAccess() throws Exception {
        if(refreshToken.isEmpty())throw new ApiFailure("authentication_required","请先登录账号",401);
        if(accessToken.isEmpty() || expiresAt<=System.currentTimeMillis()+30_000){
            try{refresh();}catch(ApiFailure error){if(isRevocation(error.code)){clearCredentials(error.code);listener.revoked("设备授权已撤销，请重新登录");}throw error;}
        }
    }
    private void refresh() throws Exception {
        JSONObject result=request("POST","/api/auth/refresh",null,new JSONObject().put("refreshToken",refreshToken));
        String rotated=result.optString("refreshToken"), access=result.optString("accessToken");
        if(rotated.isEmpty()||access.isEmpty())throw new ApiFailure("session_invalid","账号续期响应无效",502);
        secrets.put(credentialKey(),rotated);
        refreshToken=rotated; accessToken=access; expiresAt=result.optLong("expiresAt");
        JSONObject user=result.optJSONObject("user");
        if(user!=null){String next=user.optString("id");if(!accountId.isEmpty()&&!next.equals(accountId))clearDirectory();accountId=next;email=user.optString("email");admin=user.optBoolean("admin");}
        installationId=result.optString("installationId",installationId);
        if(installationId.isEmpty()&&user!=null)bindInstallation();
    }
    private JSONObject authRequest(String method,String path,JSONObject body) throws Exception {
        ensureAccess();
        try{return request(method,path,accessToken,body);}catch(ApiFailure error){
            if(error.status==401&&isRevocation(error.code)){clearCredentials(error.code);listener.revoked("设备授权已撤销，请重新登录");throw error;}
            if(error.status!=401||!"authentication_required".equals(error.code))throw error;
            refresh(); return request(method,path,accessToken,body);
        }
    }
    synchronized String exchangeSignal(int stage,String text) throws Exception {
        if(stage==0){
            signalLoginTemplate=null;
            signalFailureMessage="";
            ensureAccess();
            JSONObject info=NativeSession.accountTrustInfo(context,accountId);
            JSONObject pairing=new JSONObject(info.getString("pairing"));
            JSONObject assertion=authRequest("POST","/api/auth/signal-assertion",new JSONObject());
            JSONObject login=new JSONObject(text).put("type","login").put("user_id","")
                    .put("device_key",new JSONObject().put("version",1).put("public_key",pairing.getString("public_key")));
            login.remove("reconnect_token");
            login.remove("reconnect_version");
            login.remove("account_assertion");
            signalLoginTemplate=new JSONObject(login.toString());
            login.put("account_assertion",assertion.getString("assertion"));
            return login.toString();
        }
        JSONObject message=new JSONObject(text);
        if("login_challenge".equals(message.optString("type"))){
            JSONObject info=NativeSession.accountTrustInfo(context,accountId); JSONObject pairing=new JSONObject(info.getString("pairing"));
            String expected="A-"+installationId, userId=message.optString("user_id"), nonce=message.optString("nonce");
            if(signalLoginTemplate==null||!userId.equals(expected)||!nonce.matches("[0-9a-f]{64}"))throw new ApiFailure("signal_challenge_invalid","信令设备挑战无效",401);
            JSONArray transcript=new JSONArray().put("crossdesk.device-login.v1").put(userId).put(pairing.getString("public_key")).put(nonce);
            String signature=NativeSession.signAccountTranscript(context,accountId,transcript.toString());
            return new JSONObject(signalLoginTemplate.toString()).put("user_id",userId)
                    .put("device_key",new JSONObject().put("version",1).put("public_key",pairing.getString("public_key"))
                            .put("nonce",nonce).put("signature",signature)).toString();
        }
        if("login".equals(message.optString("type"))&&"fail".equals(message.optString("status"))){
            String code=message.optString("error_code").replaceAll("[^A-Za-z0-9_-]", "");
            signalFailureMessage="信令服务器拒绝登录"+(code.isEmpty()?"":"："+code);
            signalLoginTemplate=null;
        } else if("login".equals(message.optString("type"))&&"success".equals(message.optString("status"))){
            JSONArray capabilities=message.optJSONArray("capabilities");
            if(!"crossdesk-signal-server".equals(message.optString("service"))||message.optInt("api_version")!=1||
                    !message.optBoolean("account_host_links")||
                    !hasCapability(capabilities,"device-key-login-v1")||!hasCapability(capabilities,"account-host-links-v1")||
                    !hasCapability(capabilities,"account-installations-v1")||!hasCapability(capabilities,"account-assertions-v1")||
                    !hasCapability(capabilities,"account-turn-access-v1")||
                    !hasCapability(capabilities,"same-account-passwordless-join-v1")||
                    !message.optString("user_id").equals("A-"+installationId))
                throw new ApiFailure("signal_service_incompatible","信令服务账号能力不兼容",502);
            signalLoginTemplate=null;
            signalFailureMessage="";
        }
        return null;
    }
    private static boolean hasCapability(JSONArray values,String expected){if(values==null)return false;for(int i=0;i<values.length();i++)if(expected.equals(values.optString(i)))return true;return false;}
    private JSONObject request(String method,String path,String bearer,JSONObject body) throws Exception {
        if(serviceUrl.isEmpty())throw new ApiFailure("account_service_unconfigured","请先配置账号服务地址",503);
        HttpURLConnection connection=(HttpURLConnection)new URL(serviceUrl+path).openConnection();
        connection.setRequestMethod(method);connection.setConnectTimeout(7000);connection.setReadTimeout(10000);
        connection.setRequestProperty("Accept","application/json");connection.setRequestProperty("Cache-Control","no-store");
        if(bearer!=null&&!bearer.isEmpty())connection.setRequestProperty("Authorization","Bearer "+bearer);
        if(body!=null){connection.setDoOutput(true);connection.setRequestProperty("Content-Type","application/json");byte[] bytes=body.toString().getBytes(StandardCharsets.UTF_8);try(OutputStream out=connection.getOutputStream()){out.write(bytes);}}
        int status=connection.getResponseCode(); InputStream input=status>=400?connection.getErrorStream():connection.getInputStream();
        byte[] bytes=readBounded(input,2*1024*1024);connection.disconnect();
        JSONObject response;try{response=new JSONObject(new String(bytes,StandardCharsets.UTF_8));}catch(Exception error){response=new JSONObject();}
        if(status<200||status>=300)throw new ApiFailure(response.optString("error","account_request_failed"),response.optString("message","账号服务请求失败"),status);
        return response;
    }
    private static byte[] readBounded(InputStream input,int limit)throws Exception{if(input==null)return new byte[0];try(InputStream in=input;ByteArrayOutputStream out=new ByteArrayOutputStream()){byte[] buffer=new byte[4096];int count,total=0;while((count=in.read(buffer))>=0){total+=count;if(total>limit)throw new ApiFailure("response_too_large","账号服务响应过大",502);out.write(buffer,0,count);}return out.toByteArray();}}
    private String credentialKey(){return "account-refresh:v1:"+serviceUrl;}
    private void clearCredentials(String reason){
        try{secrets.remove(credentialKey());}catch(Exception ignored){}
        if(isRevocation(reason)||"password_reset".equals(reason)){
            try{if(!accountId.isEmpty()){secrets.remove("account-device-trust:v1:"+accountId);context.getSharedPreferences("settings",Context.MODE_PRIVATE).edit().remove("accountDeviceTrustInitialized:"+accountId).apply();}}catch(Exception ignored){}
        }
        accessToken="";refreshToken="";expiresAt=0;installationId="";signedIn=false;revoked=isRevocation(reason);relayAvailable=false;clearDirectory();
    }
    private void clearMemory(){clearCredentials("service_changed");accountId="";email="";admin=false;challengeId="";challengePurpose="";pendingEmail="";signalLoginTemplate=null;signalFailureMessage="";lastEventId=0;relayAvailable=false;}
    private void clearDirectory(){installations=Collections.emptyList();accounts=Collections.emptyList();registrationEmails=Collections.emptyList();adminPage=1;adminPages=1;lastEventId=0;}
    private void requireSession() throws ApiFailure {if(refreshToken.isEmpty())throw new ApiFailure("authentication_required","请先登录账号",401);}
    private static boolean isRevocation(String code){return "refresh_invalid".equals(code)||"refresh_revoked".equals(code)||"refresh_replayed".equals(code)||"account_unavailable".equals(code)||"installation_revoked".equals(code);}
    private static List<JSONObject> objects(JSONArray values){List<JSONObject> result=new ArrayList<>();if(values!=null)for(int i=0;i<values.length();i++){JSONObject value=values.optJSONObject(i);if(value!=null)result.add(value);}return result;}
    private static List<String> strings(JSONArray values){List<String> result=new ArrayList<>();if(values!=null)for(int i=0;i<values.length();i++){Object item=values.opt(i);String value=item instanceof JSONObject?((JSONObject)item).optString("email"):String.valueOf(item);if(!value.isEmpty()&&!"null".equals(value))result.add(value);}return result;}
}
