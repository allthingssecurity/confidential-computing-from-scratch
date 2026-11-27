import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec, rsa
def fields(buf):
    i=0
    while i<len(buf):
        key=0;s=0
        while True:
            b=buf[i];i+=1;key|=(b&0x7f)<<s;s+=7
            if b<0x80:break
        num,wt=key>>3,key&7
        if wt==0:
            v=0;s=0
            while True:
                b=buf[i];i+=1;v|=(b&0x7f)<<s;s+=7
                if b<0x80:break
        elif wt==2:
            n=0;s=0
            while True:
                b=buf[i];i+=1;n|=(b&0x7f)<<s;s+=7
                if b<0x80:break
            v=buf[i:i+n];i+=n
        elif wt==1: v=buf[i:i+8];i+=8
        elif wt==5: v=buf[i:i+4];i+=4
        yield num,wt,v
e=dict((n,v) for n,w,v in fields(open(sys.argv[1],'rb').read()))
g=list(fields(e[1])); sig=e[2]
print("sig len",len(sig))
for n,w,v in g: print(n,w,len(v) if isinstance(v,bytes) else v)
gd={}
for n,w,v in g: gd.setdefault(n,[]).append(v)
cert=x509.load_der_x509_certificate(gd[4][0])
print(cert.subject, cert.issuer, cert.public_key().__class__.__name__, cert.signature_hash_algorithm.name, cert.signature_algorithm_oid)
root=x509.load_der_x509_certificate(open(sys.argv[2],'rb').read())
print("root key", root.public_key().key_size)
try:
    root.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm); print("cert signed by root (pkcs1v15)")
except Exception as ex: print("pkcs1 fail",ex)
pk=cert.public_key()
for h in (hashes.SHA256(),hashes.SHA384(),hashes.SHA512()):
    for p in (padding.PKCS1v15(), padding.PSS(padding.MGF1(h), padding.PSS.DIGEST_LENGTH), padding.PSS(padding.MGF1(h), padding.PSS.MAX_LENGTH)):
        try: pk.verify(sig, e[1], p, h); print("OK", h.name, p.name, getattr(p,'_salt_length',None))
        except Exception: pass
snp=list(fields(gd[7][0]))
for n,w,v in snp:
    if n==2:
        m=dict((a,b) for a,_,b in fields(v)); print("vmsas",m[1],m[2].hex()[:32])
    else: print("snp",n, v if not isinstance(v,bytes) else v.hex())
print("digest",gd[5][0].hex()); print("ts",list(fields(gd[1][0])))
print("cl",gd.get(2),"commit",gd[3][0].hex() if 3 in gd else None)
