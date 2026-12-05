package org.qimen.mobile;
import android.app.*;import android.content.*;import android.net.VpnService;import android.os.*;import android.util.Log;
import org.qimen.bindings.mobile.Mobile;
public class TunnelService extends VpnService {
 boolean active=false;
 @Override public synchronized int onStartCommand(Intent i,int flags,int id){
 if(active)return START_NOT_STICKY;
 NotificationManager nm=getSystemService(NotificationManager.class);nm.createNotificationChannel(new NotificationChannel("vpn","QIMEN VPN",NotificationManager.IMPORTANCE_LOW));
 startForeground(1,new Notification.Builder(this,"vpn").setContentTitle("QIMEN 预览版").setContentText("VPN 启动中；不代表远程连通").setSmallIcon(android.R.drawable.stat_sys_warning).build());
 try{
 if(i==null||i.getStringExtra("config")==null)throw new Exception("missing config");
 Builder b=new Builder().setSession("QIMEN").setMtu(1400).addAddress("10.77.0.2",30).addRoute("0.0.0.0",0).addAddress("fd77::2",126).addRoute("::",0).addDnsServer("1.1.1.1");
 b.addDisallowedApplication(getPackageName());
 ParcelFileDescriptor p=b.establish();if(p==null)throw new Exception("VPN permission denied");int fd=p.detachFd();
 try{Mobile.start(i.getStringExtra("config"),fd);}catch(Exception e){ParcelFileDescriptor.adoptFd(fd).close();throw e;}
 active=true;nm.notify(1,new Notification.Builder(this,"vpn").setContentTitle("QIMEN VPN").setContentText("本地 VPN 已启动，远端连接按需建立").setSmallIcon(android.R.drawable.stat_sys_warning).build());
 }catch(Exception e){Log.e("QIMEN","start failed",e);stopSelf();}
 return START_NOT_STICKY;
 }
 @Override public synchronized void onDestroy(){if(active){Mobile.stop();active=false;}stopForeground(true);super.onDestroy();}
 @Override public void onRevoke(){stopSelf();}
}
