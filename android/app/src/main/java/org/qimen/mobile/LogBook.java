package org.qimen.mobile;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.regex.Pattern;

// Store only allowlisted reason codes, never exception text, addresses, requests,
// configuration, auth, PEM or stack traces. Local private file, no upload.
final class LogBook {
 private static final Set<String> PHASES=new HashSet<>(Arrays.asList("permission","service","core","node-auth","probe","relay-route","exit-route","config"));
 private static final Set<String> REASONS=new HashSet<>(Arrays.asList("denied","cancelled","timeout","unreachable","tls","auth","config","listener","start","revoked","interrupted","busy"));
 private static final Pattern LABEL=Pattern.compile("[a-z0-9][a-z0-9-]{0,31}");
 private static final LinkedHashMap<String,Long> recent=new LinkedHashMap<>();
 static String safe(String v,Set<String> allowed){return allowed.contains(v)?v:"unreachable";}
 static synchronized void add(File f,String node,String phase,String reason){
  node=node!=null&&LABEL.matcher(node).matches()?node:"local";
  phase=safe(phase,PHASES);reason=safe(reason,REASONS);
  String key=node+" "+phase+" "+reason;long now=System.currentTimeMillis();
  if(recent.containsKey(key)&&now-recent.get(key)<3000)return;
  recent.put(key,now);while(recent.size()>256)recent.remove(recent.keySet().iterator().next());
  String line=new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS Z",Locale.ROOT).format(new Date(now))+" | "+key+"\n";
  try{
   if(f.length()>65536){String old=read(f);int cut=old.indexOf('\n',old.length()/2);try(FileOutputStream out=new FileOutputStream(f,false)){out.write(old.substring(cut<0?0:cut+1).getBytes(StandardCharsets.UTF_8));}}
   try(FileOutputStream out=new FileOutputStream(f,true)){out.write(line.getBytes(StandardCharsets.UTF_8));out.getFD().sync();}
  }catch(IOException ignored){}
 }
 static synchronized String read(File f){
  if(!f.exists())return "";
  try(FileInputStream in=new FileInputStream(f);ByteArrayOutputStream out=new ByteArrayOutputStream()){
   byte[] b=new byte[4096];int n;while((n=in.read(b))!=-1)out.write(b,0,n);return new String(out.toByteArray(),StandardCharsets.UTF_8);
  }catch(IOException e){return "日志读取失败";}
 }
}
