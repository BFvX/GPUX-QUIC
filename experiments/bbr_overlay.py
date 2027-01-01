"""Generate an opt-in Go overlay for an isolated experiment. No edits to the original core."""
from pathlib import Path
import json,sys,subprocess,hashlib
def generate(core,dest):
    dest.mkdir(exist_ok=True,parents=True)
    remap={}
    for file,anchor,replacement in (
        ('client.go','\tstopClose := context.AfterFunc(c.ctx,','\tcongestion.UseBBR(q, bbr.ProfileStandard)\n\tstopClose := context.AfterFunc(c.ctx,'),
        ('server.go','func (s *Server) handleConnection(ctx context.Context, c *quic.Conn) {','func (s *Server) handleConnection(ctx context.Context, c *quic.Conn) {\n\tcongestion.UseBBR(c, bbr.ProfileStandard)')):
        original=core/'proxy/gpux/stream'/file
        text=original.read_text(encoding='utf8')
        if 'congestion.UseBBR(' in text:
            raise SystemExit('BBR already present. For the archived experiment use tag v1.0.0-lab.1.')
        pos='quic "github.com/apernet/quic-go"'
        assert text.count(pos)==1 and text.count(anchor)==1
        text=text.replace(pos,pos+'\n\t"github.com/xtls/xray-core/transport/internet/hysteria/congestion"\n\t"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"')
        text=text.replace(anchor,replacement)
        out=dest/file
        out.write_text(text,encoding='utf8',newline='\n')
        remap[str(original.resolve())]=str(out.resolve())
    (dest/'overlay.json').write_text(json.dumps(dict(Replace=remap),indent=2),encoding='utf8')
    print('Generated a client + relay overlay. Only the QUIC sender changes.')
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit('Pass the Xray-core source and an empty build folder')
    generate(Path(sys.argv[1]),Path(sys.argv[2]))
