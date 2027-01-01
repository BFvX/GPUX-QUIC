"""Replay paired application tests against your own authenticated reflect.py instance.
Pass the JSON returned by reflect.py via stdin. Do not put the key in command history.
"""
import argparse,ipaddress,json,sys,time,threading
from pathlib import Path
from benchio import getstat,parallel,test_stream
from samples import echo,first_response
from bulk import tcp_series,udp_series,datagram_bulk

def cli():
    ap=argparse.ArgumentParser()
    ap.add_argument('--gpux',type=int,required=True,help='dedicated GPUX localhost SOCKS5 port')
    ap.add_argument('--hy2',type=int,required=True,help='dedicated HY2 localhost SOCKS5 port')
    ap.add_argument('--echo',required=True,help='your own reflect.py IPv4 address')
    ap.add_argument('--output',type=Path,required=True,help='fresh results folder')
    ap.add_argument('--mode',choices=['paired','tcp','udp','first','bulk-tcp','bulk-udp','steady'],default='paired')
    ap.add_argument('--seconds',type=int,default=180)
    opt=ap.parse_args()
    if not 3<=opt.seconds<=900 or opt.gpux==opt.hy2 or not all(0<p<65536 for p in [opt.gpux,opt.hy2]):ap.error('check ports / duration')
    config=json.loads(sys.stdin.readline())
    peer=(str(ipaddress.IPv4Address(opt.echo)),int(config['port']),bytes.fromhex(config['key']))
    if len(peer[2])!=24:raise ValueError('incorrect test credential')
    opt.output.mkdir(parents=True,exist_ok=False)
    def save(data):
        part=opt.output/'measurements.part'
        part.write_text(json.dumps(data,indent=2),encoding='utf8')
        part.replace(opt.output/'measurements.json')
    ports={'GPUX':opt.gpux,'HY2':opt.hy2}
    if opt.mode!='udp':
        parallel({name:lambda p=p:test_stream(p,peer) for name,p in ports.items()})
    if opt.mode=='first':save(first_response(ports,peer,220))
    elif opt.mode=='bulk-tcp':tcp_series(ports,peer,save)
    elif opt.mode=='bulk-udp':udp_series(ports,peer,save)
    elif opt.mode=='steady':
        gate=threading.Barrier(2)
        def interactive():
            time.sleep(2.5)
            return echo(ports,peer,14,('tcp','udp'))
        jobs={k:lambda p=p:datagram_bulk(p,peer,'down',5,20,1200,gate) for k,p in ports.items()}
        jobs['echo']=interactive
        data=parallel(jobs)
        data['status']=getstat(ports['HY2'],peer)
        save(data)
    else:
        nets=('tcp','udp') if opt.mode=='paired' else (opt.mode,)
        r=echo(ports,peer,opt.seconds,nets)
        if opt.mode!='udp':r['server']=getstat(ports['GPUX'],peer)
        save(r)
if __name__=='__main__':cli()
