"""Bounded single-stream TCP and rate-limited, unidirectional UDP goodput tests."""
import socket,time,threading,math,os,struct,secrets,statistics
from benchio import stream,exact,readline,Datagram,parallel,getstat,now
from samples import stamp
MIB=1024*1024
def tcp_bulk(p,peer,side,nbytes,gate=None):
    before=stamp()
    if not 1<=nbytes<=32*MIB:raise ValueError('payload cap')
    cmd=(b'D' if side=='down' else b'U')+struct.pack('!I',nbytes)
    block=os.urandom(65536)
    with stream(p,peer,cmd) as c:
        c.settimeout(30)
        assert exact(c,1)==b'R'
        if gate:gate.wait(13)
        start=now()
        left=nbytes
        if side=='down':
            c.sendall(b'A')
            while left:
                data=c.recv(min(left,262144))
                if not data:raise EOFError('incomplete bulk stream')
                left-=len(data)
        else:
            while left:
                b=block[:min(left,len(block))]
                c.sendall(b);left-=len(b)
            ack=readline(c)
            if ack['bytes']!=nbytes:raise ValueError('bad byte count')
        elapsed=now()-start
        return dict(side=side,bytes=nbytes,seconds=round(elapsed,4),mbps=round(nbytes*8/1e6/elapsed,3),begin=before)
def tcp_series(ports,peer,save):
    records=[];order=list(ports)
    for side in ['down','up']:
        rates=[]
        for name in order:
            r=tcp_bulk(ports[name],peer,side,2*MIB)
            r.update(protocol=name,mode='pilot',run=0)
            records.append(r)
            print(r,flush=True)
            save(records)
            rates.append(r['mbps'])
            time.sleep(.6)
        # Choose identical byte counts per direction after a two-MiB warm-up.
        size=int(max(1,min(16,round(min(rates)*4.0/8.389))))*MIB
        for i in range(4):
            names=order if i%2==0 else order[::-1]
            for name in names:
                r=tcp_bulk(ports[name],peer,side,size)
                r.update(protocol=name,mode='solo',run=i+1)
                records.append(r);save(records);print(r,flush=True)
                time.sleep(.65)
        for i in range(2):
            gate=threading.Barrier(2)
            batch=parallel({name:lambda p=p:tcp_bulk(p,peer,side,size,gate) for name,p in ports.items()})
            for name,r in batch.items():
                r.update(protocol=name,mode='shared',run=i+1)
                records.append(r);print(r,flush=True)
            save(records)
            time.sleep(.85)
    return records
def datagram_bulk(port,peer,side,target,duration=3,size=1200,gate=None,control_stream=stream):
    """Deliver useful application bytes, counting each sequence only once."""
    ident=secrets.randbelow(2**32)
    pps=round(target*1e6/8/size)
    packets=round(pps*duration)
    if not 80<=size<=1250 or pps>13000 or not 1<=packets<=60000:raise ValueError('offered load outside test range')
    before=stamp()
    with Datagram(port,peer) as d:
        d.prime(ident)
        invalid=duplicates=0
        if side=='up':
            prefix=d.header+peer[2]+b'u'+struct.pack('!I',ident)
            payload=os.urandom(size-33)
            if gate:gate.wait(12)
            start=now()+.03
            for i in range(packets):
                pause=start+i/pps-now()
                if pause>0:time.sleep(pause)
                d.s.send(prefix+struct.pack('!I',i)+payload)
            interval=now()-start+1/pps
            time.sleep(.8)
            with control_stream(port,peer,b'Q'+struct.pack('!I',ident)) as ctl:
                remote=readline(ctl)
            delivered=remote['n']
            span=remote['duration']+1/pps
            assert delivered*size==remote['bytes']
        else:
            received=set()
            times=[]
            issue=[]
            stop=threading.Event()
            def receive():
                nonlocal duplicates,invalid
                d.s.settimeout(.18)
                while not stop.is_set():
                    try:raw=d.receive()
                    except socket.timeout:continue
                    except Exception as e:issue.append(type(e).__name__);return
                    t=now()
                    if raw[:1]==b'p':continue
                    if len(raw)+24!=size or raw[:1]!=b'd':
                        invalid+=1;continue
                    sid,i=struct.unpack_from('!II',raw,1)
                    if sid!=ident or i>=packets:invalid+=1;continue
                    if i in received:duplicates+=1;continue
                    received.add(i);times.append(t)
            rx=threading.Thread(target=receive,daemon=True);rx.start()
            try:
                with control_stream(port,peer,b'G') as ctl:
                    ctl.settimeout(duration+15)
                    if gate:gate.wait(12)
                    ctl.sendall(struct.pack('!IIII',ident,packets,pps,size))
                    feedback=readline(ctl)
                    assert feedback['n']==packets
                    interval=feedback['duration']
                    time.sleep(.8)
            finally:
                stop.set();rx.join(2)
            if issue:raise RuntimeError('UDP reader '+str(issue))
            delivered=len(received)
            span=times[-1]-times[0]+1/pps if times else 0
        assert delivered<=packets and not invalid
        elapsed=max(interval,span,packets/pps)
        return dict(begin=before,side=side,target=target,seconds=round(interval,4),window_s=round(elapsed,4),size=size,pps=pps,sent=packets,received=delivered,invalid=invalid,duplicates=duplicates,
            loss_pct=round(100*(1-delivered/packets),4),offered_mbps=round(packets*size*8/1e6/interval,3),mbps=round(delivered*size*8/1e6/elapsed,3))
def udp_series(ports,peer,save):
    records=[];order=list(ports)
    for side in ['down','up']:
        rates=([1,5,10,15,18,25,40] if side=='down' else [1,5,10,15,18])
        for j,target in enumerate(rates):
            for name in (order if j%2==0 else order[::-1]):
                r=datagram_bulk(ports[name],peer,side,target)
                r.update(protocol=name,mode='solo',run=1)
                records.append(r);save(records);print(r,flush=True)
                time.sleep(.55)
        for i,target in enumerate([5,15,5,15]):
            gate=threading.Barrier(2)
            batch=parallel({k:lambda p=p:datagram_bulk(p,peer,side,target,gate=gate) for k,p in ports.items()})
            for name,r in batch.items():
                r.update(protocol=name,mode='shared',run=(i//2)+1)
                records.append(r);print(r,flush=True)
            save(records);time.sleep(.55)
    return records
