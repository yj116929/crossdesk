package cn.crossdesk.mobile;

import android.content.Context;
import android.content.SharedPreferences;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.TextView;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import java.lang.reflect.Field;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class BottomNavigationTest {
    private SharedPreferences preferences;
    private java.util.Map<String,?> savedPreferences;

    @Before public void prepare(){
        Context context=InstrumentationRegistry.getInstrumentation().getTargetContext();
        preferences=context.getSharedPreferences("settings",Context.MODE_PRIVATE);
        savedPreferences=preferences.getAll();
        preferences.edit().putBoolean("networkConsent",true)
                .putString("host","remote.pigperch.top").putInt("port",443)
                .putString("accountApiUrl","https://remote.pigperch.top").commit();
    }

    @After public void restore(){
        SharedPreferences.Editor editor=preferences.edit();
        for(String key:new String[]{"networkConsent","host","port","accountApiUrl"}){
            editor.remove(key);
            Object value=savedPreferences.get(key);
            if(value instanceof Boolean)editor.putBoolean(key,(Boolean)value);
            else if(value instanceof Integer)editor.putInt(key,(Integer)value);
            else if(value instanceof String)editor.putString(key,(String)value);
        }
        editor.commit();
    }

    @Test public void threeTabsOpenDevicesRemoteAssistanceAndMine(){
        try(ActivityScenario<MainActivity> scenario=ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(activity->{
                try{
                    Field canvasField=MainActivity.class.getDeclaredField("canvas");
                    canvasField.setAccessible(true);
                    ViewGroup canvas=(ViewGroup)canvasField.get(activity);

                    View devices=findContentDescription(canvas,L10n.tr("我的设备"));
                    View assistance=findContentDescription(canvas,L10n.tr("远程协助"));
                    View mine=findContentDescription(canvas,L10n.tr("个人中心"));
                    assertNotNull(devices);assertNotNull(assistance);assertNotNull(mine);

                    devices.performClick();
                    assertEquals("devices",field(activity,"page"));
                    assistance=findContentDescription((ViewGroup)canvasField.get(activity),L10n.tr("远程协助"));
                    assistance.performClick();
                    assertEquals("home",field(activity,"page"));
                    EditText target=(EditText)field(activity,"remote");
                    assertEquals(L10n.tr("9 位设备 ID"),target.getHint().toString());
                    target.setText("123456789");
                    TextView ipMode=findText((ViewGroup)canvasField.get(activity),L10n.tr("IP 地址"));
                    assertNotNull(ipMode);ipMode.performClick();
                    assertEquals(L10n.tr("IP 地址或域名"),target.getHint().toString());
                    target.setText("192.168.1.10:8899");
                    TextView idMode=findText((ViewGroup)canvasField.get(activity),L10n.tr("设备 ID"));
                    assertNotNull(idMode);idMode.performClick();
                    assertEquals("123 456 789",target.getText().toString());
                    mine=findContentDescription((ViewGroup)canvasField.get(activity),L10n.tr("个人中心"));
                    mine.performClick();
                    assertEquals("mine",field(activity,"page"));
                }catch(Exception error){
                    throw new AssertionError(error);
                }
            });
        }
    }

    private static Object field(Object target,String name)throws Exception{
        Field value=MainActivity.class.getDeclaredField(name);value.setAccessible(true);return value.get(target);
    }

    private static View findContentDescription(View view,String description){
        CharSequence actual=view.getContentDescription();
        if(actual!=null&&description.contentEquals(actual))return view;
        if(view instanceof ViewGroup){
            ViewGroup group=(ViewGroup)view;
            for(int index=0;index<group.getChildCount();index++){
                View found=findContentDescription(group.getChildAt(index),description);
                if(found!=null)return found;
            }
        }
        return null;
    }

    private static TextView findText(View view,String expected){
        if(view instanceof TextView&&expected.contentEquals(((TextView)view).getText()))return (TextView)view;
        if(view instanceof ViewGroup){
            ViewGroup group=(ViewGroup)view;
            for(int i=0;i<group.getChildCount();i++){
                TextView found=findText(group.getChildAt(i),expected);
                if(found!=null)return found;
            }
        }
        return null;
    }
}
