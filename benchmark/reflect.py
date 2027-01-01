"""Ephemeral authenticated echo and bounded bulk-data fixture for one authorized proxy exit.
Read bind address and the only allowed peer on stdin. No filesystem writes.
"""
import os,time,sys,socket,threading,secrets,json,struct,ipaddress,hmac
clock=time.perf_counter
spec=json.loads(sys.stdin.readline())
bind=str(ipaddress.IPv4Address(spec['bind']))
peer=str(ipaddress.IPv4Address(spec['peer']))
key=secrets.token_bytes(24)
tcp=socket.socket()
tcp.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
tcp.bind((bind,0))
port=tcp.getsockname()[1]
udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
udp.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4<<20)
udp.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,2<<20)
udp.bind((bind,port))
tcp.listen(32)
senders={}
seen={}
recent={}
limit=threading.BoundedSemaphore(16)
tx_limit=threading.BoundedSemaphore(2)
max_block=48<<20
chunk=os.urandom(65536)
def exact(c,n):
    buf=b''
    while len(buf)<n:
        part=c.recv(n-len(buf))
        if not part:raise EOFError()
        buf+=part
    return buf
def emit(c,obj):
    c.sendall(json.dumps(obj,separators=(',',':')).encode()+b'\n')
def udp_rx():
    while True:
        d,src=udp.recvfrom(2048)
        if src[0]!=peer or not 33<=len(d)<=1320 or not hmac.compare_digest(d[:24],key):continue
        kind=d[24:25]
        if kind==b'e':
            udp.sendto(d,src)
            continue
        ident,index=struct.unpack_from('!II',d,25)
        if kind==b'p' and len(senders)<1000:
            senders[ident]=src
            udp.sendto(d,src)
        elif kind==b'u' and senders.get(ident)==src and index<75000:
            state=seen.setdefault(ident,[set(),0,0,0])
            if not state[0]:state[2]=clock()
            if index not in state[0]:
                state[0].add(index)
                state[1]+=len(d)
                state[3]=clock()
def udp_tx(c,ident,n,pps,size):
    if not(ident in senders and 1<=n<=60000 and 10<=pps<=13000 and 100<=size<=1250):raise ValueError()
    if not tx_limit.acquire(False):return
    try:
        dest=senders[ident]
        prefix=key+b'd'+struct.pack('!I',ident)
        fill=chunk[:size-33]
        start=clock()+.08
        for i in range(n):
            delay=start+i/pps-clock()
            if delay>0:time.sleep(delay)
            udp.sendto(prefix+struct.pack('!I',i)+fill,dest)
        elapsed=max(clock()-start+1/pps,0.00001)
        emit(c,{'n':n,'duration':elapsed})
    finally:tx_limit.release()
def serve(c):
    try:
        c.settimeout(18)
        c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        if not hmac.compare_digest(exact(c,24),key):return
        op=exact(c,1)
        if op==b'E':
            while True:
                d=c.recv(65536)
                if not d:return
                c.sendall(d)
        elif op in (b'D',b'U'):
            n=int.from_bytes(exact(c,4),'big')
            if not 0<n<=max_block:return
            left=n
            c.sendall(b'R')
            if op==b'U':
                start=None
                while left:
                    b=c.recv(min(left,65536))
                    if not b:return
                    if start is None:start=clock()
                    left-=len(b)
                emit(c,{'bytes':n,'receive_span':clock()-start})
            else:
                if exact(c,1)!=b'A':return
                while left:
                    block=chunk[:min(left,len(chunk))]
                    c.sendall(block)
                    left-=len(block)
        elif op==b'G':
            udp_tx(c,*struct.unpack('!IIII',exact(c,16)))
        elif op==b'Q':
            ident=int.from_bytes(exact(c,4),'big')
            ids,size,begin,end=seen.pop(ident,[set(),0,0,0])
            emit(c,{'n':len(ids),'bytes':size,'duration':end-begin})
        elif op==b'S':
            drops=None
            try:
                for row in open('/proc/net/udp'):
                    f=row.split()
                    if f[1].endswith(':%04X'%port):drops=int(f[-1])
            except Exception:pass
            emit(c,{'socket_drops':drops,'max_conn':16,'peer_ok':True})
    except (OSError,EOFError,ValueError):pass
    finally:
        c.close()
        limit.release()
threading.Thread(target=udp_rx,daemon=True).start()
print(json.dumps(dict(port=port,key=key.hex())),flush=True)
while True:
    c,src=tcp.accept()
    if src[0]!=peer or not limit.acquire(False):
        c.close()
        continue
    threading.Thread(target=serve,args=(c,),daemon=True).start()
