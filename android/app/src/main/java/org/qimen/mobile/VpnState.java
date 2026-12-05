package org.qimen.mobile;

// Process-local state; never persist a stale "connected" flag.
final class VpnState {
 enum Phase { OFF, PERMISSION, CONNECTING, ON, FAILED, STOPPING }
 static final class Snapshot {
  final Phase phase; final long token; final String reason;
  Snapshot(Phase p,long t,String r){phase=p;token=t;reason=r;}
 }
 private Phase phase=Phase.OFF; private long token; private String reason="";
 synchronized Snapshot get(){return new Snapshot(phase,token,reason);}
 synchronized long begin(){if(phase!=Phase.OFF&&phase!=Phase.FAILED)return -1;phase=Phase.PERMISSION;reason="";return ++token;}
 synchronized boolean grant(long t){if(t!=token||phase!=Phase.PERMISSION)return false;phase=Phase.CONNECTING;return true;}
 synchronized boolean connected(long t){if(t!=token||phase!=Phase.CONNECTING)return false;phase=Phase.ON;return true;}
 synchronized boolean fail(long t,String r){if(t!=token||phase==Phase.OFF||phase==Phase.FAILED||phase==Phase.STOPPING)return false;phase=Phase.FAILED;reason=r;return true;}
 synchronized boolean stop(long t){if(t!=token)return false;if(phase==Phase.PERMISSION){phase=Phase.OFF;return true;}if(phase==Phase.CONNECTING||phase==Phase.ON){phase=Phase.STOPPING;return true;}return false;}
 synchronized void stopped(long t){if(t==token&&phase!=Phase.FAILED){phase=Phase.OFF;reason="";}}
}
