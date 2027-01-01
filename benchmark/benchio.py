"""SOCKS5 paths to a designated reflect.py echo fixture. Only synthetic data."""
import contextlib,json,os,secrets,socket,struct,time,concurrent.futures,math,statistics
now=time.perf_counter
def exact(c,n):
    b=bytearray()
    while len(b)<n:
        s=c.recv(n-len(b))
        if not s:raise EOFError()
        b.extend(s)
    return bytes(b)
def connect(port,peer,cmd=1):
    host,dp,_=peer
    c=socket.create_connection(('127.0.0.1',port),timeout=13)
    try:
        c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        c.sendall(b'\5\1\0')
        assert exact(c,2)==b'\5\0'
        dest=socket.inet_aton(host)+struct.pack('!H',dp) if cmd==1 else bytes(6)
        c.sendall(bytes([5,cmd,0,1])+dest)
        h=exact(c,4)
        if h[:2]!=b'\5\0':raise ConnectionError('SOCKS request failed')
        reply=exact(c,4 if h[3]==1 else 16 if h[3]==4 else exact(c,1)[0])
        assigned=int.from_bytes(exact(c,2),'big')
        return c,assigned
    except BaseException:
        c.close();raise
def stream(port,peer,command=b'E'):
    c,_=connect(port,peer)
    c.sendall(peer[2]+command)
    return c
def readline(c):
    a=bytearray()
    while b'\n' not in a:
        b=c.recv(4096)
        if not b:raise EOFError()
        a.extend(b)
        if len(a)>65536:raise ValueError('bad control length')
    return json.loads(a)
class Datagram:
    def __init__(self,port,peer):
        self.port,self.peer=port,peer
        self.ctrl,p=connect(port,peer,3)
        self.s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4<<20)
        self.s.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,1<<20)
        self.s.connect(('127.0.0.1',p))
        self.s.settimeout(.35)
        self.header=bytes(3)+b'\1'+socket.inet_aton(peer[0])+struct.pack('!H',peer[1])
    def receive(self):
        b=self.s.recv(4096)
        if not b.startswith(self.header+self.peer[2]):raise ValueError('unexpected UDP source or credential')
        return b[len(self.header)+len(self.peer[2]):]
    def send(self,msg):
        self.s.send(self.header+self.peer[2]+msg)
    def prime(self,ident=0):
        probe=b'p'+struct.pack('!II',ident,0)+os.urandom(53)
        for _ in range(14):
            self.send(probe)
            end=now()+.35
            while now()<end:
                try:
                    if self.receive()==probe:return
                except socket.timeout:break
        raise TimeoutError('UDP warm-up failed')
    def close(self):
        self.s.close();self.ctrl.close()
    def __enter__(self):return self
    def __exit__(self,*a):self.close()
def parallel(jobs):
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        tasks={k:pool.submit(f) for k,f in jobs.items()}
        return {k:t.result() for k,t in tasks.items()}
def pct(samples,p):
    good=sorted(samples)
    return round(good[math.ceil(len(good)*p/100)-1],3) if good else None
def stats(samples):
    a=[v for v in samples if v is not None]
    return dict(n=len(samples),received=len(a),missing=len(samples)-len(a),missing_pct=round(100*(len(samples)-len(a))/len(samples),4),avg=round(statistics.mean(a),3) if a else None,
                p50=pct(a,50),p95=pct(a,95),p99=pct(a,99),max=round(max(a),3) if a else None,over150_or_missing=len(samples)-sum(v<=150 for v in a))
def test_stream(port,peer):
    start=now()
    with stream(port,peer) as c:
        body=secrets.token_bytes(96)
        c.sendall(body)
        assert exact(c,len(body))==body
        return round(1000*(now()-start),3)
def getstat(port,peer):
    with stream(port,peer,b'S') as c:return readline(c)
