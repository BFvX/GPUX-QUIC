"""Optional two-endpoint measurement for test traffic only. No capture files.
Host packet filters include the public peer and ephemeral per-test socket ports.
The matching data is a per-run keyed digest of the encrypted datagram prefix.
Only aggregate counts leave this process.
"""
import hashlib,collections,itertools,struct,os,sys,time,threading,subprocess as sp,socket,ipaddress,shlex,re,secrets,statistics,contextlib,base64,inspect,json
from pathlib import Path
from benchio import now,parallel,stream,exact,Datagram
def readexact(f,n):
    raw=bytearray()
    while len(raw)<n:
        d=f.read(n-len(raw))
        if not d:
            if not raw:return None
            raise EOFError('truncated capture')
        raw.extend(d)
    return bytes(raw)
def unpack_packet(d):
    if len(d)<42 or d[12:14]!=b'\x08\x00' or d[23]!=17:raise ValueError('unsupported frame')
    ip=(d[14]&15)*4
    begin=14+ip
    src,dst,n=struct.unpack_from('!HHH',d,begin)
    payload=d[begin+8:begin+8+min(n-8,48)]
    if n<8 or len(payload)!=min(n-8,48):raise ValueError('truncated header')
    return src,dst,n,ip,payload
class Trace:
    def __init__(self,pipe,key,meta=False):
        self.key=key
        self.rows=[]
        self.ready=threading.Event()
        self.error=None
        self.t=threading.Thread(target=self.read,args=(pipe,meta),daemon=True)
        self.t.start()
    def read(self,f,meta):
        try:
            first=readexact(f,24)
            if first is None:raise IOError('no header')
            fmt,scale={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}[bytes(first[:4])]
            assert struct.unpack_from(fmt+'I',first,20)[0]==1
            self.ready.set()
            while True:
                h=readexact(f,16)
                if not h:break
                sec,sub,size,orig=struct.unpack(fmt+'IIII',h)
                assert 0<size<=4096
                raw=readexact(f,size)
                if meta:
                    if len(raw)<42 or raw[12:14]!=b'\x08\x00' or raw[23]!=17:continue
                    source,ds=struct.unpack_from('!HH',raw,34)
                    self.rows.append((sec+sub/scale,source,ds))
                else:
                    src,dst,n,ip,payload=unpack_packet(raw)
                    dg=hashlib.blake2s(payload,key=self.key,digest_size=12).digest()
                    self.rows.append((sec+sub/scale,src,dst,n+ip,dg))
        except Exception as exc:
            self.error=type(exc).__name__
            self.ready.set()
    def wait_ready(self):
        if not self.ready.wait(6) or self.error:raise RuntimeError('capture setup '+str(self.error))
    def finish(self):
        self.t.join(45)
        if self.t.is_alive() or self.error:raise RuntimeError('capture failed '+str(self.error))
def measure_offset(ssh):
    a=[]
    for _ in range(6):
        t0=time.time()
        _,f,_=ssh.exec_command('date +%s.%N')
        remote=float(f.read())
        t1=time.time()
        a.append((t1-t0,remote-(t0+t1)/2))
    return min(a)[1]
def compact_capture():
    # Run on the authorized relay. Only keyed, fixed-length datagram identifiers
    # and timestamps are sent back after the measurement has finished.
    args=json.loads(sys.stdin.readline())
    key=bytes.fromhex(args['key'])
    proc=sp.Popen(['timeout','-s','INT','-k','3',str(args['duration']),'tcpdump','-p','-n','-i',args['ifname'],'-B','8192','-U','--immediate-mode','-s','116','-w','-',args['filter']],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE)
    first=readexact(proc.stdout,24)
    if not first or bytes(first[:4])!=b'\xd4\xc3\xb2\xa1' or struct.unpack_from('<I',first,20)[0]!=1:raise RuntimeError('relay capture format')
    sys.stdout.buffer.write(b'OK\n');sys.stdout.flush()
    out=bytearray()
    while True:
        hdr=readexact(proc.stdout,16)
        if not hdr:break
        sec,sub,n,_=struct.unpack('<IIII',hdr)
        if not 1<=n<=116:raise RuntimeError('oversize capture record')
        src,dst,size,ip,body=unpack_packet(readexact(proc.stdout,n))
        dg=hashlib.blake2s(body,key=key,digest_size=12).digest()
        out.extend(struct.pack('!dHHH12s',sec+sub/1e6,src,dst,size+ip,dg))
        if len(out)>24*1024*1024:raise RuntimeError('metadata budget')
    stderr=proc.stderr.read()
    if proc.wait() not in (0,124) or not re.search(br'(?m)^0 packets dropped by kernel',stderr):raise RuntimeError('relay collection dropped frames')
    sys.stdout.buffer.write(struct.pack('!I',len(out))+out)
    sys.stdout.flush()
def packed_remote(ssh,dev,where,seconds,key):
    code='import sys,struct,json,subprocess as sp,hashlib,re\n'+inspect.getsource(readexact)+inspect.getsource(unpack_packet)+inspect.getsource(compact_capture)+'\ncompact_capture()'
    cmd="python3 -u -c 'import base64;exec(base64.b64decode(\""+base64.b64encode(code.encode()).decode()+"\"))'"
    i,o,err=ssh.exec_command(cmd,timeout=seconds+55)
    i.write(json.dumps(dict(key=key.hex(),duration=seconds,filter=where,ifname=dev))+'\n')
    i.flush()
    if o.readline().strip()!='OK':raise RuntimeError('relay collection did not start')
    return o
def finish_packed(o):
    h=readexact(o,4)
    if not h:raise RuntimeError('relay capture failed')
    n=struct.unpack('!I',h)[0]
    if n>24*1024*1024:raise ValueError('capture length')
    payload=readexact(o,n)
    if o.channel.recv_exit_status()!=0:raise RuntimeError('relay metadata incomplete')
    return list(struct.iter_unpack('!dHHH12s',payload))
def remote(ssh,dev,where,seconds,key,meta=False):
    assert re.fullmatch(r'[a-zA-Z0-9._-]{1,16}',dev)
    cmd='timeout -s INT -k 3 '+str(int(seconds))+' tcpdump -p -n -i '+dev+' -B 4096 -U --immediate-mode -s '+('42' if meta else '116')+' -w - '+shlex.quote(where)
    _,o,e=ssh.exec_command(cmd,timeout=seconds+12)
    trace=Trace(o,key,meta)
    trace.wait_ready()
    return trace,o,e
def finish_remote(cap):
    trace,o,stderr=cap
    trace.finish()
    raw=stderr.read().decode('utf8','replace')
    code=o.channel.recv_exit_status()
    found=re.search(r'(\d+) packets dropped by kernel',raw)
    if code not in (0,124) or not found or int(found[1])!=0:raise RuntimeError('remote capture not lossless')
    return trace.rows
def classify(rows,ports):
    out=collections.defaultdict(list)
    for t,src,dst,sz,digest in rows:
        if src in ports:server=src;direct='down';client=dst
        elif dst in ports:server=dst;direct='up';client=src
        else:continue
        out[server,client,direct].append((t,sz,digest))
    return out
class PathStats:
    def __init__(self,ssh,local_id,server_if,home,jp,server_ports,local_ports):
        self.ssh=ssh
        self.local_id=str(int(local_id));self.dev=server_if
        self.home=str(ipaddress.IPv4Address(home))
        self.jp=str(ipaddress.IPv4Address(jp))
        self.serv=server_ports
        self.loc=local_ports
        self.hashkey=os.urandom(24)
        self.dump=str(Path(os.environ['ProgramFiles'])/'Wireshark/dumpcap.exe')
    def identify(self,exercise):
        # During this step only Ethernet, IPv4 and UDP headers are read (42 bytes).
        f='udp and src host '+self.home+' and ('+' or '.join('dst port '+str(p) for p in self.serv.values())+')'
        cap=remote(self.ssh,self.dev,f,4,self.hashkey,True)
        exercise()
        matched=finish_remote(cap)
        natports={}
        for name,port in self.serv.items():
            candidates=collections.Counter(s for _,s,d in matched if d==port)
            if len(candidates)!=1 or max(candidates.values())<8:raise RuntimeError('non-unique test source, refusing payload capture')
            natports[name]=next(iter(candidates))
        self.nat=natports
    def start(self,secs):
        self.offset=measure_offset(self.ssh)
        cond=lambda name,pp:'(port %d and (%s))'%(self.serv[name],' or '.join('port '+str(p) for p in pp))
        localfilter='udp and host '+self.jp+' and ('+' or '.join(cond(k,ps) for k,ps in self.loc.items())+')'
        remotefilter='udp and host '+self.home+' and ('+' or '.join(cond(k,[p]) for k,p in self.nat.items())+')'
        self.rc=packed_remote(self.ssh,self.dev,remotefilter,secs+9,self.hashkey)
        cmd=[self.dump,'-i',self.local_id,'-p','-s','116','-B','16','-f',localfilter,'-F','pcap','-q','-a','duration:'+str(secs+8),'-w','-']
        self.pc=sp.Popen(cmd,stdout=sp.PIPE,stderr=sp.PIPE,stdin=sp.DEVNULL,creationflags=sp.CREATE_NO_WINDOW)
        self.lc=Trace(self.pc.stdout,self.hashkey)
        self.lc.wait_ready()
        self.fromtime=time.time()
        self.totime=self.fromtime+secs+.27
    def end(self):
        remote_rows=finish_packed(self.rc)
        self.lc.finish()
        err=self.pc.stderr.read().decode('utf8','replace')
        if self.pc.wait(4)!=0:raise RuntimeError('capture failed')
        local_rows=self.lc.rows
        part=re.search(r'Packets received/dropped.*?:\s*([0-9]+)/([0-9]+)',err)
        dropped=int(part[2]) if part else None
        if dropped:raise RuntimeError('local packet capture dropped frames')
        l,r=[classify(rows,set(self.serv.values())) for rows in (local_rows,remote_rows)]
        result={}
        for name,server in self.serv.items():
            ident=self.nat[name]
            uplink=r[server,ident,'up']
            hashes={v for t,s,v in uplink}
            possible={i:sum(1 for t,s,v in l[server,i,'up'] if v in hashes) for i in self.loc[name]}
            client=max(possible,key=possible.get)
            if possible[client]<8:raise RuntimeError('no matched test path')
            result[name]={}
            for direction in ('up','down'):
                tx=l[server,client,direction];rx=r[server,ident,direction]
                if direction=='down':tx,rx=rx,tx
                diff=0 if direction=='up' else self.offset
                window=[(t-diff,sz,h) for t,sz,h in tx if self.fromtime<=t-diff<self.totime]
                sent=collections.Counter((sz,h) for _,sz,h in window)
                received=collections.Counter((sz,h) for _,sz,h in rx)
                lost=sum((sent-received).values())
                big=sum(1 for _,sz,_ in window if sz>1500)
                if big or not sent:raise RuntimeError('offload or no frames detected')
                result[name][direction]=dict(sent=len(window),matched=len(window)-lost,missing=lost,missing_pct=round(100*lost/len(window),4),ip_bytes=sum(sz for _,sz,_ in window))
        return dict(paths=result,remote_capture_drops=0,local_capture_drops=dropped,window_s=round(self.totime-self.fromtime,3))
