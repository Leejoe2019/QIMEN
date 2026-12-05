package org.qimen.mobile;
import java.io.File;
import java.nio.file.Files;
public class StateSmoke {
 static void check(boolean ok){if(!ok)throw new AssertionError();}
 public static void main(String[] args)throws Exception{
  VpnState s=new VpnState();long a=s.begin();check(s.get().phase==VpnState.Phase.PERMISSION);
  check(s.fail(a,"denied"));check(s.get().phase==VpnState.Phase.FAILED);check(!s.grant(a));
  long b=s.begin();check(s.grant(b));check(!s.connected(a));check(s.connected(b));check(s.get().phase==VpnState.Phase.ON);
  check(s.stop(b));s.stopped(b);check(s.get().phase==VpnState.Phase.OFF);
  long c=s.begin();check(s.grant(c));check(s.fail(c,"timeout"));check(!s.connected(c));s.stopped(c);check(s.get().phase==VpnState.Phase.FAILED);
  long d=s.begin();check(s.stop(d));check(!s.grant(d));check(s.get().phase==VpnState.Phase.OFF);
  File f=Files.createTempFile("qimen-log",".txt").toFile();
  LogBook.add(f,"node140","probe","timeout");LogBook.add(f,"sensitive secret","relay-route","SECRET auth=123");
  String saved=LogBook.read(f);check(saved.contains("node140 probe timeout"));check(saved.contains("local relay-route unreachable"));check(!saved.contains("SECRET"));check(!saved.contains("sensitive secret"));
  LogBook.add(f,"node150","node-auth","tls");check(LogBook.read(f).contains("node150 node-auth tls"));
  f.delete();System.out.println("permission, state, timeout, persistent redacted journal: PASS");
 }
}
