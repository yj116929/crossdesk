package cn.crossdesk.mobile;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class GitHubReleaseMetadata {
    private static final Pattern ANDROID_APK =
            Pattern.compile("(?:crossdesk|perchdesk)-android-arm64-v(.+)\\.apk");

    private GitHubReleaseMetadata() {}

    static byte[] normalize(byte[] response) {
        if (response == null || response.length == 0 || response.length > 256 * 1024) return null;
        try {
            JSONObject release = new JSONObject(new String(response, StandardCharsets.UTF_8));
            if (release.has("version") || release.has("latest_version")) return response;

            String tag = release.optString("tag_name", "");
            if (tag.startsWith("android-") || tag.startsWith("ios-")) tag = tag.substring(tag.indexOf('-') + 1);
            if (tag.startsWith("v") || tag.startsWith("V")) tag = tag.substring(1);
            if (!NativeSession.nValidAppVersion(tag)) return null;

            String publishedAt = release.optString("published_at", "");
            String releaseDate = publishedAt.length() >= 10 ? publishedAt.substring(0, 10) : "";
            JSONObject metadata = new JSONObject()
                    .put("version", tag)
                    .put("latest_version", tag)
                    .put("releaseName", release.optString("name", ""))
                    .put("releaseNotes", release.optString("body", ""))
                    .put("releaseDate", releaseDate);
            JSONArray assets = release.optJSONArray("assets");
            if (assets != null) {
                JSONObject downloads = new JSONObject();
                for (int index = 0; index < assets.length(); index++) {
                    JSONObject asset = assets.optJSONObject(index);
                    if (asset == null) continue;
                    Matcher match = ANDROID_APK.matcher(asset.optString("name", ""));
                    if (!match.matches()) continue;
                    String version = match.group(1);
                    if (!NativeSession.nValidAppVersion(version)) continue;
                    downloads.put("android-arm64", new JSONObject()
                            .put("version", version)
                            .put("releaseName", release.optString("name", ""))
                            .put("releaseNotes", release.optString("body", ""))
                            .put("releaseDate", releaseDate));
                    break;
                }
                metadata.put("downloads", downloads);
            }
            return metadata.toString().getBytes(StandardCharsets.UTF_8);
        } catch (JSONException error) {
            return null;
        }
    }
}
