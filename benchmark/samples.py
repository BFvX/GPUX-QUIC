"""Clocked, matched application echo probes. No node addresses or credentials in output."""
import socket,os,struct,threading,time,contextlib,sys,datetime,statistics,random
from benchio import now,stream,exact,Datagram,stats,pct,parallel,test_stream,getstat
def stamp():return datetime.datetime.now().astimezone().isoformat(timespec='seconds')
sizes=(64,96,160,384,764,1140,1200,512)
def packet(net,i):
    size=96 if net=='tcp' else sizes[i%len(sizes)]-24
    return b'e'+struct.pack('!II',i,size)+bytes([1+(i%249)])*(size-9)
def echo(ports,peer,duration,networks=('tcp','udp'),ready=None,after=None):
    d={};stop=threading.Event()
    with contextlib.ExitStack() as owned:
        paths={}
        for net in networks:
            for name,p in ports.items():
                c=owned.enter_context(stream(p,peer) if net=='tcp' else Datagram(p,peer))
                paths[(net,name)]=c
        def prime(key):
            c=paths[key]
            if key[0]=='tcp':
                p=os.urandom(96)
                c.sendall(p);assert exact(c,len(p))==p
                c.settimeout(duration+9)
            else:c.prime();c.s.settimeout(.15)
        parallel({k:lambda k=k:prime(k) for k in paths})
        if ready:ready()
        for k in paths:
            count=duration*(16 if k[0]=='tcp' else 64)
            d[k]=dict(sent=[0.]*count,rtt=[None]*count,duplicate=0,bad=0,late=0,reordered=0,errors=[])
        def reader(k):
            c=paths[k];row=d[k];last=-1
            while not stop.is_set():
                try:
                    raw=exact(c,96) if k[0]=='tcp' else c.receive()
                    t=now()
                    if raw[:1]==b'p' and k[0]=='udp':continue
                    i=struct.unpack_from('!I',raw,1)[0]
                    if i>=len(row['sent']) or raw!=packet(k[0],i) or not row['sent'][i]:
                        row['bad']+=1;continue
                    if row['rtt'][i] is not None:row['duplicate']+=1;continue
                    if i<last:row['reordered']+=1
                    last=max(last,i)
                    row['rtt'][i]=round((t-row['sent'][i])*1000,3)
                except socket.timeout:continue
                except Exception as ex:
                    if not stop.is_set():row['errors'].append(type(ex).__name__)
                    break
        readers=[threading.Thread(target=reader,args=(k,),daemon=True) for k in paths]
        for r in readers:r.start()
        start=now()+.1
        started=stamp()
        order=list(ports)
        for tick in range(duration*64):
            deadline=start+tick/64
            if tick and tick%(30*64)==0:
                print('elapsed',tick//64,'s',[(k[0],k[1],sum(1 for q in row['rtt'] if q)) for k,row in d.items()],flush=True)
            if tick%4 and 'udp' not in networks:continue
            delay=deadline-now()
            if delay>0:time.sleep(delay)
            for net in networks:
                if net=='tcp' and tick%4:continue
                i=tick//4 if net=='tcp' else tick
                body=packet(net,i)
                for name in (order if i%2==0 else order[::-1]):
                    k=(net,name);c=paths[k]
                    d[k]['sent'][i]=now()
                    if net=='tcp':c.sendall(body)
                    else:c.send(body)
        finish=now()
        # Equal grace period for both protocols. Missing packets are not treated as latency samples.
        time.sleep(3)
        stop.set()
        for k,c in paths.items():
            if k[0]=='tcp':
                try:c.shutdown(socket.SHUT_RDWR)
                except OSError:pass
        for t in readers:t.join(1)
        result={'begin':started,'duration':duration,'elapsed_s':round(finish-start,3),'metrics':{},'skew_p99_ms':{},'rtt_ms':{}}
        for net in networks:
            result['metrics'][net]={};result['rtt_ms'][net]={}
            columns=[d[(net,name)]['sent'] for name in ports]
            result['skew_p99_ms'][net]=pct([(max(times)-min(times))*1000 for times in zip(*columns)],99)
            for name in ports:
                row=d[(net,name)]
                assert not row['errors'] and not row['bad'], (net,name,row['errors'],row['bad'])
                m=stats(row['rtt'])
                m.update(reordered=row['reordered'],bad=row['bad'],duplicates=row['duplicate'])
                result['metrics'][net][name]=m
                result['rtt_ms'][net][name]=row['rtt']
        if after:result['outer']=after()
        return result
def first_response(ports,peer,n=200):
    vals={k:[] for k in ports}
    errors={k:[] for k in ports}
    offsets=[]
    def run(name,p,target):
        if (slack:=target-now())>0:time.sleep(slack)
        t=now()
        try:vals[name].append(test_stream(p,peer))
        except Exception as e:vals[name].append(None);errors[name].append(type(e).__name__)
        return t
    begin=stamp()
    for i in range(n):
        target=now()+.003
        times=parallel({k:lambda k=k,p=p:run(k,p,target) for k,p in ports.items()})
        offsets.append((max(times.values())-min(times.values()))*1e3)
        if i%50==49:print('fresh connections',i+1,flush=True)
        if (slack:=target+.25-now())>0:time.sleep(slack)
    return dict(begin=begin,metrics={k:stats(v) for k,v in vals.items()},rtt_ms=vals,errors=errors,skew_p99_ms=pct(offsets,99))
