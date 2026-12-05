package org.qimen.mobile;

import android.app.*;
import android.content.*;
import android.net.VpnService;
import android.os.*;
import java.io.File;
import java.util.concurrent.*;
import org.qimen.bindings.mobile.Mobile;
import org.qimen.bindings.mobile.EventSink;

public class TunnelService extends VpnService {
 static final VpnState STATE=new VpnState();
 static final Handler MAIN=new Handler(Looper.getMainLooper());
 static final ExecutorService WORK=Executors.newSingleThreadExecutor();
 static volatile boolean busy=false;
 static final String MARK="qimen_service";
 private long token=-1;
 private volatile boolean destroyed;
 private ParcelFileDescriptor tun;
 static File logFile(Context c){return new File(c.getFilesDir(),"qimen-events.log");}
 static void log(Context c,String n,String p,String r){LogBook.add(logFile(c),n,p,r);}
 static void mark(Context c,boolean v){c.getSharedPreferences(MARK,0).edit().putBoolean("active",v).commit();}
 static String reason(Throwable e){String m=String.valueOf(e.getMessage());if(m.contains("configuration"))return "config";if(m.contains("listener"))return "listener";if(e instanceof SecurityException)return "denied";return "start";}
 private Notification note(String message){
  return new Notification.Builder(this,"vpn").setContentTitle("QIMEN VPN").setContentText(message).setSmallIcon(android.R.drawable.stat_sys_warning).build();
 }
 @Override public int onStartCommand(Intent i,int flags,int id){
  if(token!=-1)return START_NOT_STICKY;
  token=i==null?-1:i.getLongExtra("token",-1);final long t=token;
  try{
   NotificationManager nm=getSystemService(NotificationManager.class);
   nm.createNotificationChannel(new NotificationChannel("vpn","QIMEN VPN",NotificationManager.IMPORTANCE_LOW));
   startForeground(1,note("连接中"));
   if(STATE.get().token!=t||STATE.get().phase!=VpnState.Phase.CONNECTING){stopSelf();return START_NOT_STICKY;}
   if(VpnService.prepare(this)!=null)throw new SecurityException("permission missing");
   String config=i.getStringExtra("config");if(config==null)throw new IllegalArgumentException("configuration");
   busy=true;mark(this,true);
   Builder b=new Builder().setSession("QIMEN").setMtu(1400).addAddress("10.77.0.2",30).addRoute("0.0.0.0",0).addAddress("fd77::2",126).addRoute("::",0).addDnsServer("1.1.1.1");
   b.addDisallowedApplication(getPackageName());
   tun=b.establish();if(tun==null)throw new SecurityException("VPN permission missing");
   final int fd=ParcelFileDescriptor.dup(tun.getFileDescriptor()).detachFd();
   Context ctx=getApplicationContext();
   WORK.execute(()->{
    try{
     Mobile.start(config,fd,new EventSink(){public void report(String n,String p,String r){if(!destroyed){log(ctx,n,p,r);if("core".equals(p)&&"listener".equals(r))MAIN.post(()->fail(t,"core","listener"));}}});
     if(!Mobile.isRunning())throw new IllegalStateException("core not running");
     MAIN.post(()->{if(!destroyed&&STATE.connected(t)){nm.notify(1,note("本地 VPN 已连接 · 端到端未验证"));}else stopSelf();});
    }catch(Throwable e){MAIN.post(()->fail(t,"core",reason(e)));}
   });
   MAIN.postDelayed(()->{if(STATE.get().token==t&&STATE.get().phase==VpnState.Phase.CONNECTING)fail(t,"service","timeout");},15000);
  }catch(Throwable e){fail(t,"service",reason(e));}
  return START_NOT_STICKY;
 }
 private void fail(long t,String phase,String r){if(STATE.fail(t,r))log(this,"local",phase,r);stopSelf();}
 @Override public void onRevoke(){fail(token,"permission","revoked");}
 @Override public void onDestroy(){
  destroyed=true;
  try{if(tun!=null)tun.close();}catch(Exception ignored){}
  stopForeground(true);
  final long t=token;Context ctx=getApplicationContext();
  WORK.execute(()->{try{Mobile.stop();}catch(Throwable e){log(ctx,"local","core","start");}finally{mark(ctx,false);busy=false;STATE.stopped(t);}});
  super.onDestroy();
 }
}
