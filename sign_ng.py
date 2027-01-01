"""Sign release builds locally. Private key and password do not go into APKs or source archives."""
import ctypes as ct,secrets,os,subprocess as sp,zipfile,struct,hashlib,json,re
from pathlib import Path
root=Path(__file__).resolve().parent
def dpapi(data,encrypt):
    class Blob(ct.Structure):
        _fields_=[('size',ct.c_ulong),('address',ct.c_void_p)]
    payload=ct.create_string_buffer(data)
    source=Blob(len(data),ct.addressof(payload))
    target=Blob()
    dp=ct.WinDLL('crypt32',use_last_error=True)
    op=dp.CryptProtectData if encrypt else dp.CryptUnprotectData
    if not op(ct.byref(source),None,None,None,None,1,ct.byref(target)):
        raise ct.WinError(ct.get_last_error())
    try:
        return ct.string_at(target.address,target.size)
    finally:
        ct.windll.kernel32.LocalFree(ct.c_void_p(target.address))

vault=Path(os.environ['LOCALAPPDATA'])/'Rnetch-ISIF-BF6'/'gpux-xray'/'local-signing'
vault.mkdir(exist_ok=True,parents=True)
key=vault/'gpux-ng.p12'
passfile=vault/'gpux-ng.dpapi'
if not passfile.exists():
    assert not key.exists(), 'Missing DPAPI data for existing key'
    with passfile.open('xb') as f:f.write(dpapi(secrets.token_hex(32).encode(),True))
token=dpapi(passfile.read_bytes(),False).decode('ascii')
environ=dict(os.environ, GPUX_NG_SIGN=token)
jdk=Path(os.environ.get('JAVA_HOME',root/'.tools'/'jdk'))/'bin'
bt=Path(os.environ.get('ANDROID_HOME',root/'.tools'/'sdk'))/'build-tools'/'37.0.0'
def run(*cmd):
    p=sp.run(cmd,env=environ,capture_output=True)
    if p.returncode!=0:
        print((p.stderr+p.stdout).decode('utf8','replace').replace(token,"***")[:520])
        raise RuntimeError("Command failed: "+str(cmd[0]))
    return p.stdout.decode('utf8','replace')
if not key.exists():
    run(jdk/'keytool.exe','-genkeypair','-keystore',key,'-storetype','PKCS12','-alias','gpux-ng','-keyalg','RSA','-keysize','3072','-validity','10000','-dname','CN=GPUX Local','-storepass:env','GPUX_NG_SIGN','-keypass:env','GPUX_NG_SIGN')
jars=[jdk/'java.exe','-jar',bt/'lib/apksigner.jar']
inp=root/'v2rayNG/V2rayNG/app/build/outputs/apk/playstore/release'
output=Path(os.environ.get('GPUX_OUTPUT',root/'out'))
output.mkdir(exist_ok=True,parents=True)
(root/'logs').mkdir(exist_ok=True)
report={}
for suffix in ['arm64-v8a','universal','x86_64','armeabi-v7a','x86']:
    p,=inp.glob('*gpux.2_'+suffix+'.apk')
    out=output/p.name
    run(*jars,'sign','--ks',key,'--ks-key-alias','gpux-ng','--ks-pass','env:GPUX_NG_SIGN','--key-pass','env:GPUX_NG_SIGN','--v4-signing-enabled','false','--out',out,p)
    info=run(*jars,'verify','--verbose','--print-certs',out)
    assert all('Verified using v'+str(i)+' scheme' in info and re.search(r'Verified using v'+str(i)+r' scheme.*true',info) for i in (2,3))
    cert=re.search(r'certificate SHA-256 digest: ([a-f0-9]+)',info)[1]
    run(bt/'zipalign.exe','-c','-P','16','4',out)
    badging=run(bt/'aapt2.exe','dump','badging',out)
    assert "package: name='com.v2ray.ang.gpux'" in badging and "versionName='2.4.10-gpux.2'" in badging and 'application-debuggable' not in badging
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None
        assert all(z.getinfo('assets/'+f).file_size>50000 for f in ['geoip.dat','geosite.dat','geoip-only-cn-private.dat'])
        assert 'v2rayNG GPUX' in badging
        libs=[n for n in z.namelist() if n.startswith('lib/') and n.endswith('.so')]
        abis=sorted(set(n.split('/')[1] for n in libs))
        assert abis==(['arm64-v8a','armeabi-v7a','x86','x86_64'] if suffix=='universal' else [suffix])
        for name in libs:
            data=z.read(name)
            assert data[:4]==b'\x7fELF'
            if name.endswith('/libgojni.so'):assert b'gpux-stream/1' in data and b'proxy/gpux' in data and b'WarmupDefault' in data
            if name.endswith('/libgojni.so'):
                assert b'../Xray-core' in data and b'../AndroidLibXrayLite' in data
                assert b'GPUX_UDP_CANDIDATES' in data and b'gpux.firstAuthenticated' in data
                assert str(Path.home()).lower().encode() not in data.lower() and str(Path.home().as_posix()).lower().encode() not in data.lower()
            if data[4]==2:
                start,=struct.unpack_from('<Q',data,32)
                step,count=struct.unpack_from('<HH',data,54)
                for i in range(count):
                    off=start+step*i
                    if struct.unpack_from('<I',data,off)[0]==1:
                        assert struct.unpack_from('<Q',data,off+48)[0]>=16384, name
    report[suffix]=dict(sha256=hashlib.sha256(out.read_bytes()).hexdigest(),bytes=out.stat().st_size,cert_sha256=cert,abis=abis)
    print(out.name,out.stat().st_size,'v2/v3 verified, aligned, release, native GPUX checked',flush=True)
assert len({v['cert_sha256'] for v in report.values()})==1
(output/'ng-release.json').write_text(json.dumps(report,indent=2))
