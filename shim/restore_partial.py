import os,struct,sys
backup,device=sys.argv[1],sys.argv[2]
fd=os.open(device,os.O_RDWR)
n=0
with open(backup,'rb') as f:
    while True:
        rec=f.read(520)
        if len(rec)<520: break
        off=struct.unpack('<Q',rec[:8])[0]
        os.pwrite(fd,rec[8:],off); n+=1
os.fsync(fd); os.close(fd)
print(f"restored {n} blocks")
