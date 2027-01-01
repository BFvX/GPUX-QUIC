"""One client-side crossover trial; start the three dedicated clients separately."""
from pathlib import Path
import argparse,ipaddress,json,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'benchmark'))
from samples import echo,parallel,test_stream,getstat,first_response
from bulk import tcp_bulk

def run():
    parser=argparse.ArgumentParser()
    for q in ('reno','bbr'):
        parser.add_argument('--'+q,type=int,required=True)
    parser.add_argument('--hy2',type=int)
    parser.add_argument('--server-only',action='store_true',help='Use stock and BBR clients against the same temporary BBR server')
    parser.add_argument('--echo',required=True)
    parser.add_argument('--round',type=int,choices=[1,2,3,4],required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    keys=json.loads(sys.stdin.readline())
    peer=(str(ipaddress.IPv4Address(args.echo)),int(keys['port']),bytes.fromhex(keys['key']))
    assert len(peer[2])==24 and not args.output.exists()
    if args.server_only:
        if args.round>3 or args.reno==args.bbr:parser.error('use rounds 1 to 3 and distinct local clients')
        ports={'Stock':args.reno,'Both':args.bbr}
        parallel({k:lambda p=p:test_stream(p,peer) for k,p in ports.items()})
        r=dict(echo=echo(ports,peer,16,('tcp',)),rates=[])
        order=list(ports)
        if args.round%2==0:order.reverse()
        for side,n,clients in [('down',8<<20,order),('up',2<<20,order[::-1])]:
            for k in clients:
                a=tcp_bulk(ports[k],peer,side,n)
                a.update(client=k)
                r['rates'].append(a)
                time.sleep(.55)
        with args.output.open('x',encoding='utf8') as f:json.dump(r,f,indent=2)
        return
    if args.hy2 is None:parser.error('pass --hy2 or --server-only')
    plan=[['GPUX','BBR','HY2'],['HY2','BBR','GPUX'],['BBR','GPUX','HY2'],['HY2','GPUX','BBR']]
    lookup={'GPUX':args.reno,'BBR':args.bbr,'HY2':args.hy2}
    if len(set(lookup.values()))!=3:parser.error('use three different SOCKS ports')
    i=args.round-1
    order=plan[i]
    ports={k:lookup[k] for k in order}
    parallel({k:lambda p=p:test_stream(p,peer) for k,p in ports.items()})
    r=dict(index=i+1,swapped=i in (1,2),echo=echo(ports,peer,30,('tcp',)),fresh=first_response(ports,peer,30),rates=[])
    for side,n,clients in [('down',1<<20,order),('up',4<<20,order[::-1]),('down',8<<20,['BBR','HY2'] if i%2==0 else ['HY2','BBR'])]:
        for k in clients:
            a=tcp_bulk(ports[k],peer,side,n)
            a.update(protocol=k)
            if n==8<<20:a.update(extended=True)
            r['rates'].append(a)
            time.sleep(.55)
    assert getstat(ports['BBR'],peer)['socket_drops']==0
    with args.output.open('x',encoding='utf8') as f:json.dump(r,f,indent=2)
if __name__=='__main__':run()
