package org.qimen.mobile;
import android.app.*;import android.os.*;import android.content.*;import android.net.VpnService;import android.graphics.Color;import android.view.*;import android.widget.*;import org.json.*;import java.util.*;
public class MainActivity extends Activity {
 final ArrayList<JSONObject> nodes=new ArrayList<>(); LinearLayout root; String selected=""; final String[] groups={"我的节点","中继节点","出口节点"};
 @Override public void onCreate(Bundle b){super.onCreate(b);try{JSONArray a=new JSONArray(getPreferences(0).getString("nodes","[]"));for(int i=0;i<a.length();i++)nodes.add(a.getJSONObject(i));}catch(Exception ignored){}render();}
 void save(){JSONArray a=new JSONArray();for(JSONObject n:nodes)a.put(n);getPreferences(0).edit().putString("nodes",a.toString()).apply();}
 JSONObject find(String id){for(JSONObject n:nodes)if(n.optString("id").equals(id))return n;return null;}
 void move(JSONObject n,int g){if(n==null)return;try{if(g==2)for(JSONObject v:nodes)if(v.optInt("group")==2)v.put("group",0);n.put("group",g);save();render();}catch(Exception e){toast(e.toString());}}
 void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
 TextView text(String s,int size){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(Color.WHITE);t.setPadding(12,12,12,12);return t;}
 Button button(String s,Runnable f){Button b=new Button(this);b.setText(s);b.setOnClickListener(v->f.run());return b;}
 void render(){
 ScrollView scroll=new ScrollView(this);root=new LinearLayout(this);root.setOrientation(1);root.setPadding(20,20,20,20);root.setBackgroundColor(0xff111827);scroll.addView(root);setContentView(scroll);
 root.addView(text("QIMEN   ·   Hysteria2",24));
 LinearLayout bar=new LinearLayout(this);bar.addView(button("添加节点",()->edit(null)));bar.addView(button("删除节点",()->{JSONObject n=find(selected);if(n!=null)new AlertDialog.Builder(this).setMessage("删除 "+selected+"？").setPositiveButton("删除",(d,w)->{nodes.remove(n);selected="";save();render();}).setNegativeButton("取消",null).show();else toast("请先选择卡片");}));root.addView(bar);
 for(int g=0;g<3;g++){final int group=g;LinearLayout area=new LinearLayout(this);area.setOrientation(1);area.setBackgroundColor(0xff1f2937);area.setPadding(8,8,8,20);area.addView(text(groups[g]+"  ·  拖动卡片到此",18));area.setMinimumHeight(140);
 area.setOnDragListener((v,e)->{switch(e.getAction()){case DragEvent.ACTION_DRAG_STARTED:return true;case DragEvent.ACTION_DRAG_ENTERED:v.setAlpha(.7f);return true;case DragEvent.ACTION_DRAG_EXITED:case DragEvent.ACTION_DRAG_ENDED:v.setAlpha(1f);return true;case DragEvent.ACTION_DROP:move(find(e.getClipData().getItemAt(0).getText().toString()),group);return true;default:return true;}});
 for(JSONObject n:nodes){if(n.optInt("group")!=g)continue;String id=n.optString("id");TextView card=text(id+"  ·  "+n.optString("host")+":"+n.optInt("port")+"\nHY2  "+n.optString("hop"),16);card.setBackgroundColor(id.equals(selected)?0xff155e75:0xff374151);LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.setMargins(0,6,0,6);area.addView(card,lp);
 card.setOnClickListener(v->{selected=id;new AlertDialog.Builder(this).setTitle(id).setItems(new String[]{"编辑","移至我的节点","移至中继节点","设为出口节点"},(d,w)->{if(w==0)edit(n);else move(n,w-1);}).setNegativeButton("取消",(d,w)->render()).show();});card.setOnLongClickListener(v->{selected=id;return v.startDragAndDrop(ClipData.newPlainText("node",id),new View.DragShadowBuilder(v),null,0);});}
 LinearLayout.LayoutParams ap=new LinearLayout.LayoutParams(-1,-2);ap.setMargins(0,10,0,10);root.addView(area,ap);}
 root.addView(button("启动 VPN",()->{try{config();Intent i=VpnService.prepare(this);if(i!=null)startActivityForResult(i,7);else startTunnel();}catch(Exception e){toast(e.getMessage());}}));
 root.addView(button("停止 VPN",()->stopService(new Intent(this,TunnelService.class))));
 root.addView(text("预览版：上行镜像 / 固定出口 / TCP 与 DNS。节点需配置认证及有效 TLS 证书。",14));
 }
 void edit(JSONObject old){LinearLayout form=new LinearLayout(this);form.setOrientation(1);String[] keys={"id","host","port","hop","auth","sni","ca"};String[] hints={"节点 ID（小写字母/数字/连字符）","IP / 域名","主端口","跳跃范围（可空，例如 20000-20100）","认证（至少16字符）","TLS SNI（可空）","CA PEM（可空）"};EditText[] ed=new EditText[keys.length];
 for(int i=0;i<keys.length;i++){ed[i]=new EditText(this);ed[i].setHint(hints[i]);if(i==2)ed[i].setInputType(2);if(i==4)ed[i].setInputType(129);if(old!=null)ed[i].setText(old.optString(keys[i]));form.addView(ed[i]);}
 ScrollView sc=new ScrollView(this);sc.addView(form);AlertDialog dlg=new AlertDialog.Builder(this).setTitle("节点配置").setView(sc).setPositiveButton("保存",null).setNegativeButton("取消",null).create();dlg.setOnShowListener(v->dlg.getButton(-1).setOnClickListener(w->{try{JSONObject n=new JSONObject();for(int i=0;i<keys.length;i++)n.put(keys[i],i==2?Integer.parseInt(ed[i].getText().toString()):ed[i].getText().toString().trim());String id=n.getString("id");if(!id.matches("[a-z0-9][a-z0-9-]{0,31}")||n.getString("host").isEmpty()||n.getInt("port")<1||n.getInt("port")>65535||n.getString("auth").length()<16)throw new Exception("请检查 ID / IP / 端口 / 认证");if(find(id)!=null&&find(id)!=old)throw new Exception("ID 已存在");n.put("group",old==null?0:old.optInt("group"));if(old!=null)nodes.remove(old);nodes.add(n);selected=id;save();dlg.dismiss();render();}catch(Exception e){toast(e.getMessage());}}));dlg.show();}
 String config()throws Exception{JSONArray a=new JSONArray();JSONObject exit=null;for(JSONObject n:nodes){if(n.optInt("group")==1)a.put(n);if(n.optInt("group")==2)exit=n;}if(exit==null)throw new Exception("请设置一个出口节点");return new JSONObject().put("relays",a).put("exit",exit).toString();}
 void startTunnel(){try{Intent i=new Intent(this,TunnelService.class).putExtra("config",config());startForegroundService(i);}catch(Exception e){toast(e.getMessage());}}
 @Override protected void onActivityResult(int r,int c,Intent d){super.onActivityResult(r,c,d);if(r==7&&c==RESULT_OK)startTunnel();}
}
