package org.qimen.mobile;
import android.app.*;import android.os.*;import android.content.*;import android.net.VpnService;import android.graphics.Color;import android.view.*;import android.widget.*;import org.json.*;import java.util.*;import java.util.concurrent.*;import java.text.SimpleDateFormat;import org.qimen.bindings.mobile.Mobile;
public class MainActivity extends Activity {
 final ArrayList<JSONObject> nodes=new ArrayList<>(); LinearLayout root; String selected=""; final String[] groups={"我的节点","中继节点","出口节点"};
 static final VpnState S=TunnelService.STATE; static final Handler H=TunnelService.MAIN; static String pendingConfig; static int pendingRequest=-1; static final ExecutorService PROBES=Executors.newSingleThreadExecutor(); static final Map<String,Long> lastProbe=new HashMap<>(); static final Set<String> probing=new HashSet<>(); final Map<String,TextView> results=new HashMap<>(); Switch vpn; TextView status; boolean rendering; final Runnable tick=new Runnable(){public void run(){refresh();H.postDelayed(this,500);}};
 @Override public void onCreate(Bundle b){super.onCreate(b);if(!TunnelService.busy&&S.get().phase==VpnState.Phase.OFF&&getSharedPreferences(TunnelService.MARK,0).getBoolean("active",false)){TunnelService.log(this,"local","service","interrupted");TunnelService.mark(this,false);}try{JSONArray a=new JSONArray(getPreferences(0).getString("nodes","[]"));for(int i=0;i<a.length();i++)nodes.add(a.getJSONObject(i));}catch(Exception ignored){}render();}
 @Override protected void onResume(){super.onResume();H.removeCallbacks(tick);tick.run();}
 @Override protected void onPause(){H.removeCallbacks(tick);super.onPause();}
 void save(){JSONArray a=new JSONArray();for(JSONObject n:nodes)a.put(n);getPreferences(0).edit().putString("nodes",a.toString()).apply();}
 JSONObject find(String id){for(JSONObject n:nodes)if(n.optString("id").equals(id))return n;return null;}
 void move(JSONObject n,int g){if(n==null)return;try{if(g==2)for(JSONObject v:nodes)if(v.optInt("group")==2)v.put("group",0);n.put("group",g);save();render();}catch(Exception e){toast(e.toString());}}
 void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
 TextView text(String s,int size){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(Color.WHITE);t.setPadding(12,12,12,12);return t;}
 Button button(String s,Runnable f){Button b=new Button(this);b.setText(s);b.setOnClickListener(v->f.run());return b;}
 void render(){
 results.clear();ScrollView scroll=new ScrollView(this);root=new LinearLayout(this);root.setOrientation(1);root.setPadding(20,20,20,20);root.setBackgroundColor(0xff111827);scroll.addView(root);setContentView(scroll);
 root.addView(text("QIMEN   ·   Hysteria2",24));
 LinearLayout bar=new LinearLayout(this);bar.addView(button("添加节点",()->edit(null)));bar.addView(button("删除节点",()->{JSONObject n=find(selected);if(n!=null)new AlertDialog.Builder(this).setMessage("删除 "+selected+"？").setPositiveButton("删除",(d,w)->{nodes.remove(n);getSharedPreferences("probe",0).edit().remove(selected).apply();selected="";save();render();}).setNegativeButton("取消",null).show();else toast("请先选择卡片");}));root.addView(bar);
 for(int g=0;g<3;g++){final int group=g;LinearLayout area=new LinearLayout(this);area.setOrientation(1);area.setBackgroundColor(0xff1f2937);area.setPadding(8,8,8,20);area.addView(text(groups[g]+"  ·  拖动卡片到此",18));area.setMinimumHeight(140);
 area.setOnDragListener((v,e)->{switch(e.getAction()){case DragEvent.ACTION_DRAG_STARTED:return true;case DragEvent.ACTION_DRAG_ENTERED:v.setAlpha(.7f);return true;case DragEvent.ACTION_DRAG_EXITED:case DragEvent.ACTION_DRAG_ENDED:v.setAlpha(1f);return true;case DragEvent.ACTION_DROP:move(find(e.getClipData().getItemAt(0).getText().toString()),group);return true;default:return true;}});
 for(JSONObject n:nodes){if(n.optInt("group")!=g)continue;String id=n.optString("id");TextView card=text(id+"  ·  "+n.optString("host")+":"+n.optInt("port")+"\nHY2  "+n.optString("hop"),16);card.setBackgroundColor(id.equals(selected)?0xff155e75:0xff374151);LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.setMargins(0,6,0,6);area.addView(card,lp); TextView result=text("",14); results.put(id,result); area.addView(result); area.addView(button("刷新延迟",()->probe(n)));
 card.setOnClickListener(v->{selected=id;new AlertDialog.Builder(this).setTitle(id).setItems(new String[]{"编辑","移至我的节点","移至中继节点","设为出口节点"},(d,w)->{if(w==0)edit(n);else move(n,w-1);}).setNegativeButton("取消",(d,w)->render()).show();});card.setOnLongClickListener(v->{selected=id;return v.startDragAndDrop(ClipData.newPlainText("node",id),new View.DragShadowBuilder(v),null,0);});}
 LinearLayout.LayoutParams ap=new LinearLayout.LayoutParams(-1,-2);ap.setMargins(0,10,0,10);root.addView(area,ap);}
 vpn=new Switch(this);vpn.setText("VPN");root.addView(vpn);
 status=text("",16);root.addView(status);
 vpn.setOnCheckedChangeListener((v,on)->{if(!rendering){if(on)requestVpn();else stopVpn();refresh();}});
 root.addView(button("查看本地失败日志",()->{TextView log=text(LogBook.read(TunnelService.logFile(this)),13);log.setTextIsSelectable(true);ScrollView sv=new ScrollView(this);sv.addView(log);new AlertDialog.Builder(this).setTitle("本地脱敏日志（不上传）").setView(sv).setPositiveButton("关闭",null).show();}));
 root.addView(text("单节点测量：主端口 HY2 TLS/认证握手，非端到端代理验证。仅手动测试已配置且有权访问的节点。预览版 TCP 与 DNS。",14));
 refresh();
 }
 void edit(JSONObject old){LinearLayout form=new LinearLayout(this);form.setOrientation(1);String[] keys={"id","host","port","hop","auth","sni","ca"};String[] hints={"节点 ID（小写字母/数字/连字符）","IP / 域名","主端口","跳跃范围（可空，例如 20000-20100）","认证（至少16字符）","TLS SNI（可空）","CA PEM（可空）"};EditText[] ed=new EditText[keys.length];
 for(int i=0;i<keys.length;i++){ed[i]=new EditText(this);ed[i].setHint(hints[i]);if(i==2)ed[i].setInputType(2);if(i==4)ed[i].setInputType(129);if(old!=null)ed[i].setText(old.optString(keys[i]));form.addView(ed[i]);}
 ScrollView sc=new ScrollView(this);sc.addView(form);AlertDialog dlg=new AlertDialog.Builder(this).setTitle("节点配置").setView(sc).setPositiveButton("保存",null).setNegativeButton("取消",null).create();dlg.setOnShowListener(v->dlg.getButton(-1).setOnClickListener(w->{try{JSONObject n=new JSONObject();for(int i=0;i<keys.length;i++)n.put(keys[i],i==2?Integer.parseInt(ed[i].getText().toString()):ed[i].getText().toString().trim());String id=n.getString("id");if(!id.matches("[a-z0-9][a-z0-9-]{0,31}")||n.getString("host").isEmpty()||n.getInt("port")<1||n.getInt("port")>65535||n.getString("auth").length()<16)throw new Exception("请检查 ID / IP / 端口 / 认证");if(find(id)!=null&&find(id)!=old)throw new Exception("ID 已存在");n.put("group",old==null?0:old.optInt("group"));if(old!=null){nodes.remove(old);getSharedPreferences("probe",0).edit().remove(old.optString("id")).apply();}nodes.add(n);selected=id;save();dlg.dismiss();render();}catch(Exception e){toast(e.getMessage());}}));dlg.show();}
 String config()throws Exception{JSONArray a=new JSONArray();JSONObject exit=null;for(JSONObject n:nodes){if(n.optInt("group")==1)a.put(n);if(n.optInt("group")==2)exit=n;}if(exit==null)throw new Exception("请设置一个出口节点");return new JSONObject().put("relays",a).put("exit",exit).toString();}
 void requestVpn(){
  if(TunnelService.busy){toast("正在清理，请稍后");return;}
  long t=S.begin();if(t<0)return;
  try{pendingConfig=config();Intent i=VpnService.prepare(this);
   if(i==null){startTunnel(t);return;}
   pendingRequest=1000+(int)(t%30000);startActivityForResult(i,pendingRequest);
   H.postDelayed(()->{if(S.get().token==t&&S.get().phase==VpnState.Phase.PERMISSION){failure(t,"permission","timeout");}},60000);
  }catch(Exception e){failure(t,"config","config");}
 }
 void failure(long t,String phase,String reason){if(S.fail(t,reason)){TunnelService.log(this,"local",phase,reason);toast("VPN 失败："+describe(reason));}pendingConfig=null;refresh();}
 void startTunnel(long t){
  if(!S.grant(t))return;
  try{Intent i=new Intent(this,TunnelService.class).putExtra("config",pendingConfig).putExtra("token",t);pendingConfig=null;startForegroundService(i);
   H.postDelayed(()->{if(S.get().token==t&&S.get().phase==VpnState.Phase.CONNECTING){failure(t,"service","timeout");stopService(new Intent(this,TunnelService.class));}},20000);
  }catch(Exception e){failure(t,"service","start");}
 }
 void stopVpn(){
  VpnState.Snapshot s=S.get();if(!S.stop(s.token))return;
  if(s.phase==VpnState.Phase.PERMISSION){pendingConfig=null;TunnelService.log(this,"local","permission","cancelled");}
  else if(!stopService(new Intent(this,TunnelService.class)))S.stopped(s.token);
 }
 @Override protected void onActivityResult(int r,int c,Intent d){super.onActivityResult(r,c,d);VpnState.Snapshot s=S.get();if(r!=pendingRequest||s.phase!=VpnState.Phase.PERMISSION)return;pendingRequest=-1;if(c==RESULT_OK)startTunnel(s.token);else failure(s.token,"permission","denied");refresh();}
 static String describe(String r){switch(r){case "denied":return "未授权或拒绝";case "cancelled":return "取消";case "revoked":return "授权被撤销";case "timeout":return "超时";case "tls":return "TLS 证书验证失败";case "auth":return "认证失败";case "config":return "配置无效或缺少出口";case "listener":return "本地监听失败";case "start":return "服务或核心启动失败";default:return "不可达或连接失败";}}
 void refresh(){
  if(vpn==null)return;VpnState.Snapshot s=S.get();rendering=true;
  vpn.setChecked(s.phase==VpnState.Phase.PERMISSION||s.phase==VpnState.Phase.CONNECTING||s.phase==VpnState.Phase.ON);
  vpn.setEnabled(s.phase!=VpnState.Phase.STOPPING&&!(TunnelService.busy&&(s.phase==VpnState.Phase.FAILED||s.phase==VpnState.Phase.OFF)));
  rendering=false;String label;
  switch(s.phase){case PERMISSION:label="等待系统授权";break;case CONNECTING:label="连接中（启动本地 VPN 核心）";break;case ON:label="已连接（本地 VPN；端到端未验证）";break;case FAILED:label="失败："+describe(s.reason);break;case STOPPING:label="正在断开";break;default:label="已断开";}
  status.setText(label);
  for(Map.Entry<String,TextView> e:results.entrySet()){String id=e.getKey();String value=getSharedPreferences("probe",0).getString(id,"尚未测量");e.getValue().setText(probing.contains(id)?"测量中… | 上次："+value:value);}
 }
 void probe(JSONObject n){
  String id=n.optString("id");long now=SystemClock.elapsedRealtime();
  if(find(id)!=n||!id.matches("[a-z0-9][a-z0-9-]{0,31}")||n.optString("host").isEmpty()||n.optInt("port")<1||n.optInt("port")>65535||n.optString("auth").length()<16){TunnelService.log(this,id,"probe","config");toast("节点配置无效");return;}
  if(!probing.isEmpty()){toast("已有节点测量正在执行");return;}
  if(lastProbe.containsKey(id)&&now-lastProbe.get(id)<30000){toast("每个节点至少间隔 30 秒");return;}
  new AlertDialog.Builder(this).setTitle("刷新 "+id+" 延迟").setMessage("仅对你有权访问的该节点执行一次主端口 HY2 认证握手，不请求第三方目标。").setNegativeButton("取消",null).setPositiveButton("测量",(d,w)->measure(n)).show();
 }
 void measure(JSONObject n){
  String id=n.optString("id");long now=SystemClock.elapsedRealtime();if(find(id)!=n||!probing.isEmpty()||lastProbe.containsKey(id)&&now-lastProbe.get(id)<30000)return;
  lastProbe.put(id,now);probing.add(id);String raw=n.toString();Context ctx=getApplicationContext();refresh();
  PROBES.execute(()->{
   String code;try{code=Mobile.probe(raw);}catch(Throwable ex){code="unreachable";}
   final String r=code;
   H.post(()->{probing.remove(id);String value=(r.matches("ok:[0-9]+")?r.substring(3)+" ms":describe(r))+" · "+new SimpleDateFormat("MM-dd HH:mm:ss",Locale.ROOT).format(new Date());
    if(find(id)==n)ctx.getSharedPreferences("probe",0).edit().putString(id,value).apply();
    if(!r.startsWith("ok:"))TunnelService.log(ctx,id,"probe",r);refresh();});
  });
 }
}
