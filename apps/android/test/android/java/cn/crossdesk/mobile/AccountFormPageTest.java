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
import java.lang.reflect.Method;
import static org.junit.Assert.*;

@RunWith(AndroidJUnit4.class)
public class AccountFormPageTest {
    private SharedPreferences preferences;
    private java.util.Map<String,?> savedPreferences;

    @Before public void prepare(){
        Context context=InstrumentationRegistry.getInstrumentation().getTargetContext();
        preferences=context.getSharedPreferences("settings",Context.MODE_PRIVATE);
        savedPreferences=preferences.getAll();
        preferences.edit().putBoolean("networkConsent",true)
                .putString("host","127.0.0.1").putInt("port",443).commit();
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

    @Test public void shortPasswordKeepsRegistrationCodeAndPageInPlace(){
        try(ActivityScenario<MainActivity> scenario=ActivityScenario.launch(MainActivity.class)){
            scenario.onActivity(activity->{
                try{
                    Field accountPagesField=MainActivity.class.getDeclaredField("accountPages");
                    accountPagesField.setAccessible(true);
                    Object pages=accountPagesField.get(activity);
                    setField(pages,"mode","register");
                    setField(pages,"email","admin@example.test");
                    setField(pages,"password","short");
                    setField(pages,"code","123456");
                    setField(pages,"challengeReady",true);
                    Method showFlow=pages.getClass().getDeclaredMethod("showFlow");
                    showFlow.setAccessible(true);
                    showFlow.invoke(pages);

                    ViewGroup canvas=(ViewGroup)field(activity,"canvas");
                    EditText code=findInput(canvas,L10n.tr("6 位邮箱验证码"));
                    EditText password=findInput(canvas,L10n.tr("设置密码"));
                    assertNotNull(code);
                    assertNotNull(password);
                    code.setText("123456");
                    password.setText("short");
                    TextView submit=findText(canvas,L10n.tr("创建账号"));
                    assertNotNull(submit);
                    submit.performClick();

                    assertEquals("account-flow",field(activity,"page"));
                    assertEquals("123456",code.getText().toString());
                    assertEquals("short",password.getText().toString());
                    assertTrue(hasVisibleValidationError(canvas));
                }catch(Exception error){
                    throw new AssertionError(error);
                }
            });
        }
    }

    private static Object field(Object target,String name)throws Exception{
        Field field=MainActivity.class.getDeclaredField(name);field.setAccessible(true);return field.get(target);
    }

    private static void setField(Object target,String name,Object value)throws Exception{
        Field field=target.getClass().getDeclaredField(name);field.setAccessible(true);field.set(target,value);
    }

    private static TextView findText(View view,String expected){
        if(view instanceof TextView && view.isClickable() && expected.contentEquals(((TextView)view).getText()))return (TextView)view;
        if(view instanceof ViewGroup){
            ViewGroup parent=(ViewGroup)view;
            for(int index=0;index<parent.getChildCount();index++){
                TextView match=findText(parent.getChildAt(index),expected);
                if(match!=null&&match.isEnabled())return match;
            }
        }
        return null;
    }

    private static boolean hasVisibleValidationError(View view){
        if(view instanceof TextView){
            CharSequence text=((TextView)view).getText();
            if(text!=null&&text.toString().contains(L10n.tr("密码至少需要 10 个字符")))return true;
        }
        if(view instanceof ViewGroup){
            ViewGroup parent=(ViewGroup)view;
            for(int index=0;index<parent.getChildCount();index++)
                if(hasVisibleValidationError(parent.getChildAt(index)))return true;
        }
        return false;
    }

    private static EditText findInput(View view,String hint){
        if(view instanceof EditText){
            CharSequence actual=((EditText)view).getHint();
            if(actual!=null&&hint.contentEquals(actual))return (EditText)view;
        }
        if(view instanceof ViewGroup){
            ViewGroup parent=(ViewGroup)view;
            for(int index=0;index<parent.getChildCount();index++){
                EditText match=findInput(parent.getChildAt(index),hint);
                if(match!=null)return match;
            }
        }
        return null;
    }

}
