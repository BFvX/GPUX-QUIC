"""Order-balanced eight-MiB transfer control. All clients see the same pre-transfer rest."""
import time,threading
from samples import parallel,test_stream,getstat
from bulk import tcp_bulk

def compare(ports,target,record):
    modes=[['Stock','Both','HY2'],['HY2','Stock','Both'],['Both','HY2','Stock']]
    data=[]
    assert set(ports)==set(modes[0])
    for idx,order in enumerate(modes,1):
        # 8 seconds of measured cooling time after the preceding transfer.
        for name in order:
            time.sleep(8)
            r=tcp_bulk(ports[name],target,'down',8<<20)
            r.update(client=name,mode='solo',run=idx)
            print(idx,'rested',name,r['mbps'],flush=True)
            data.append(r);record(data)
        time.sleep(8)
        gate=threading.Barrier(3)
        matched=parallel({k:lambda k=k:tcp_bulk(ports[k],target,'down',8<<20,gate) for k in order})
        for k,r in matched.items():
            r.update(client=k,mode='shared',run=idx)
            data.append(r)
        print(idx,'concurrent',[(k,r['mbps']) for k,r in matched.items()],flush=True)
        record(data)
    assert getstat(ports['Both'],target)['socket_drops']==0
    return data

if __name__=='__main__':
    import argparse,sys,json,ipaddress
    from pathlib import Path
    ap=argparse.ArgumentParser()
    for name in ('stock','bbr','hy2'):
        ap.add_argument('--'+name,required=True,type=int)
    ap.add_argument('--echo',required=True)
    ap.add_argument('--output',type=Path,required=True)
    opt=ap.parse_args()
    cfg=json.loads(sys.stdin.readline())
    peer=(str(ipaddress.IPv4Address(opt.echo)),int(cfg['port']),bytes.fromhex(cfg['key']))
    ports={'Stock':opt.stock,'Both':opt.bbr,'HY2':opt.hy2}
    if len(set(ports.values()))!=3 or len(peer[2])!=24 or opt.output.exists():
        ap.error('verify three separate local ports, one-time key and new output path')
    def save(values):
        opt.output.write_text(json.dumps(values,indent=2),encoding='utf8')
    parallel({k:lambda p=p:test_stream(p,peer) for k,p in ports.items()})
    compare(ports,peer,save)
