/*
 * RTBuddy v11 -> legacy v10 management protocol, for raw ARM64 iOS 14.0/14.1/14.5.
 * Build: cc -std=c11 -O2 -Wall -Wextra -Werror rtbridge.c -o rtbridge
 * Usage: ./rtbridge input.raw output.raw
 *
 * No donor, UUID, hardcoded kernel address, code cave, or external library.
 * Instruction templates deliberately restrict this to the analyzed layout.
 * All external BL targets are recovered from the input's original code.
 * See RTBRIDGE.md for protocol differences and validation limitations.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <limits.h>

#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
typedef struct { uint64_t va, off, size; uint32_t prot; } Segment;
static Segment segments[64];
static size_t nsegments, length;
static unsigned char *data;
static void die(const char *s) { fprintf(stderr,"rtbridge: %s\n",s); exit(1); }
static int range(uint64_t o, uint64_t n) { return o<=length && n<=length-o; }
static uint32_t u32(uint64_t o) {
    if (!range(o,4)) die("truncated input");
    return (uint32_t)data[o] | (uint32_t)data[o+1]<<8 |
           (uint32_t)data[o+2]<<16 | (uint32_t)data[o+3]<<24;
}
static uint64_t u64(uint64_t o) { return u32(o) | (uint64_t)u32(o+4)<<32; }
static void put32(uint64_t o, uint32_t w) {
    if (!range(o,4)) die("patch outside file");
    for (unsigned i=0;i<4;i++) data[o+i]=(unsigned char)(w>>(8*i));
}
static uint64_t va(uint64_t o) {
    for(size_t i=0;i<nsegments;i++) {
        Segment *s=&segments[i];
        if(o>=s->off && o-s->off<s->size) return s->va+(o-s->off);
    }
    die("unmapped file offset"); return 0;
}
static uint64_t offset(uint64_t a, uint64_t n, int executable) {
    for(size_t i=0;i<nsegments;i++) {
        Segment *s=&segments[i];
        if(a>=s->va && a-s->va<=s->size && n<=s->size-(a-s->va) &&
           (!executable || (s->prot&4))) return s->off+(a-s->va);
    }
    die("invalid code/reference target"); return 0;
}
static void macho(void) {
    if (!range(0,32) || u32(0)!=0xfeedfacf || u32(4)!=0x0100000c ||
        u32(12)!=2) die("expected a raw ARM64 MH_EXECUTE Mach-O");
    uint32_t nc=u32(16), bytes=u32(20);
    if(!range(32,bytes) || nc>bytes/8) die("invalid load commands");
    uint64_t p=32, end=32+(uint64_t)bytes;
    for(uint32_t i=0;i<nc;i++) {
        if(p>end || end-p<8) die("truncated load command");
        uint32_t cmd=u32(p), sz=u32(p+4);
        if(sz<8 || sz>end-p || (sz&7)) die("invalid load command size");
        if(cmd==0x19) {
            if(sz<72 || nsegments==COUNT(segments)) die("invalid segment table");
            uint64_t a=u64(p+24), vs=u64(p+32), o=u64(p+40), fs=u64(p+48);
            if(fs>vs || !range(o,fs) || a>UINT64_MAX-vs ||
               (uint64_t)u32(p+64)*80>sz-72) die("invalid segment bounds");
            if(fs) {
                for(size_t j=0;j<nsegments;j++) {
                    Segment *t=&segments[j];
                    if((o<t->off+t->size && t->off<o+fs) ||
                       (a<t->va+t->size && t->va<a+fs)) die("overlapping segments");
                }
                segments[nsegments++]=(Segment){a,o,fs,u32(p+60)};
            }
        }
        p+=sz;
    }
    if(p!=end || !nsegments) die("invalid Mach-O command table");
}
static uint32_t mask(uint32_t w) {
    return (w&0x7c000000u)==0x14000000u ? 0xfc000000u : UINT32_MAX;
}
static size_t pattern_hits(const uint32_t *pat,size_t count,uint64_t *hit) {
    size_t found=0; uint64_t bytes=count*4;
    for(size_t i=0;i<nsegments;i++) {
        Segment *s=&segments[i];
        if(!(s->prot&4) || s->size<bytes) continue;
        for(uint64_t o=s->off;o<=s->off+s->size-bytes;o+=4) {
            size_t j=0;
            for(;j<count;j++) if((u32(o+4*j)&mask(pat[j]))!=(pat[j]&mask(pat[j]))) break;
            if(j==count) { *hit=o; found++; }
        }
    }
    return found;
}
static uint64_t find_pattern(const uint32_t *pat,size_t count) {
    uint64_t hit=0;
    size_t found=pattern_hits(pat,count,&hit);
    if(found!=1) die(found ? "ambiguous RTBuddy layout; no output written" :
                                "unsupported or already modified RTBuddy layout; no output written");
    return hit;
}
static int64_t signed_bits(uint32_t x, unsigned bits) {
    return (int64_t)(x & ((1u<<bits)-1)) - ((x & (1u<<(bits-1))) ? (INT64_C(1)<<bits) : 0);
}
static uint64_t target(uint64_t o) {
    uint32_t w=u32(o);
    if((w&0xfc000000u)!=0x94000000u) die("expected BL relocation");
    uint64_t t=va(o)+(uint64_t)(signed_bits(w,26)*4);
    offset(t,4,1); return t;
}
static void relocate(uint64_t o, uint64_t t) {
    int64_t delta;
    uint64_t from=va(o);
    if(t>=from) {
        if(t-from>INT64_MAX) die("branch overflow");
        delta=(int64_t)(t-from);
    } else {
        if(from-t>INT64_MAX) die("branch overflow");
        delta=-(int64_t)(from-t);
    }
    if((delta&3) || delta<-(INT64_C(1)<<27) || delta>=(INT64_C(1)<<27)) die("BL out of range");
    put32(o,0x94000000u | ((uint32_t)(delta/4)&0x03ffffffu));
}
static const uint32_t hello_pattern[] = {
    0xd100c3ffu,0xa9014ff4u,0xa9027bfdu,0x910083fdu,0xaa0003f3u,0xaa0003e5u,
    0xf8470ca0u,0xb940d408u,0x7100111fu,0x54000060u,0x7140211fu,0x540004c1u,
    0xaa1303e6u,0xb80e4cc1u,0x12003c28u,0x71002d1fu,0x54000388u,0x53107c28u,
    0x71002d1fu,0x54000323u,0x528000a1u,0x97ffe280u,0xd2800000u,0x9400218au,
    0x7100001fu,0x1a9f07e8u,0x39440269u,0x331f1d28u,0xd2800169u,0xf2a00169u,
    0xf2e00409u,0xb3602109u,0xf90007e9u,0xf9400268u,0xf9407508u,0x910023e1u,
    0xaa1303e0u,0xd2800002u,0x52800023u,0xd63f0100u,0xa9427bfdu,0xa9414ff4u,
    0x9100c3ffu,0xd65f03c0u,0x910023e2u,0x910023e4u,0xaa1303e1u,0xaa1303e3u,
    0x94001df2u,0xaa1303e0u,0x94001dd6u,
};
static const uint32_t map_pattern[] = {
    0xd10143ffu,0xa9015ff8u,0xa90257f6u,0xa9034ff4u,0xa9047bfdu,0x910103fdu,
    0xaa0003f3u,0xf9403800u,0xb940d408u,0x7100151fu,0x540007a1u,0xaa0103f4u,
    0xd3609437u,0x924d0036u,0x39440668u,0x531b6af5u,0x340000a8u,0xaa1303e0u,
    0xaa1503e1u,0x940000a8u,0x14000013u,0x5ac01288u,0x4b0802a8u,0x11008101u,
    0x97ffde75u,0x34000134u,0x340000b5u,0x36000094u,0xf9403a60u,0xaa1503e1u,
    0x97ffdf72u,0x110006b5u,0x53017e94u,0x35ffff34u,0x710002ffu,0x1a9f17e0u,
    0xb4000076u,0x52800028u,0x39040668u,0x2a0003e8u,0xaa1782c9u,0xaa080128u,
    0xb2490108u,0xf90007e8u,0xf9400268u,0xf9407508u,0x910023e1u,0xaa1303e0u,
    0xd2800002u,0x52800023u,0xd63f0100u,0x7100001fu,0xfa400ac4u,0x54000180u,
    0xf9403a60u,0x528000c1u,0x97ffe22au,0xb9410668u,0x340000c8u,0x7100051fu,
    0x1a9f17e1u,0xaa1303e0u,0x97fffeeau,0x14000002u,0x52800000u,0xa9447bfdu,
    0xa9434ff4u,0xa94257f6u,0xa9415ff8u,0x910143ffu,0xd65f03c0u,0xaa1303e0u,
    0x94001de3u,
};
/* Audited 14.5 compiler layouts. BL targets are decoded from the input. */
static const uint32_t hello_pattern_145[] = {
    0xd100c3ffu,0xa9014ff4u,0xa9027bfdu,0x910083fdu,0xaa0003f3u,0xf90007ffu,
    0xaa0003e5u,0xf8470ca0u,0xb940d408u,0x7100111fu,0x54000060u,0x7140211fu,
    0x540004a1u,0xb900e661u,0x12003c28u,0x71002d1fu,0x54000388u,0x53107c28u,
    0x71002d1fu,0x54000323u,0x528000a1u,0x97ffe20eu,0xd2800000u,0x940021d4u,
    0x7100001fu,0x1a9f07e8u,0x39440269u,0x331f1d28u,0xd2800169u,0xf2a00169u,
    0xf2e00409u,0xb3602109u,0xf90007e9u,0xf9400268u,0xf9407508u,0x910023e1u,
    0xaa1303e0u,0xd2800002u,0x52800023u,0xd63f0100u,0xa9427bfdu,0xa9414ff4u,
    0x9100c3ffu,0xd65f03c0u,0x910023e2u,0x910023e4u,0xaa1303e1u,0xaa1303e3u,
    0x94001e3bu,0xaa1303e0u,0x94001e1fu,
};
static const uint32_t map_pattern_145[] = {
    0xd10143ffu,0xa9015ff8u,0xa90257f6u,0xa9034ff4u,0xa9047bfdu,0x910103fdu,
    0xaa0003f3u,0xf9403800u,0xb940d408u,0x7100151fu,0x54000781u,0xaa0103f4u,
    0xd3609437u,0x924d0036u,0x39440668u,0x531b6af5u,0x340000a8u,0xaa1303e0u,
    0xaa1503e1u,0x940000a7u,0x14000013u,0x5ac01288u,0x4b0802a8u,0x11008101u,
    0x97ffddf2u,0x34000134u,0x340000b5u,0x36000094u,0xf9403a60u,0xaa1503e1u,
    0x97ffdefeu,0x110006b5u,0x53017e94u,0x35ffff34u,0x710002ffu,0x1a9f17e0u,
    0xb4000076u,0x52800028u,0x39040668u,0x2a0003e8u,0xaa1782c9u,0xaa080128u,
    0xb2490108u,0xf90007e8u,0xf9400268u,0xf9407508u,0x910023e1u,0xaa1303e0u,
    0xd2800002u,0x52800023u,0xd63f0100u,0xb40001b6u,0x35000180u,0xf9403a60u,
    0x528000c1u,0x97ffe1b9u,0xb9410668u,0x340000c8u,0x7100051fu,0x1a9f17e1u,
    0xaa1303e0u,0x97fffeeau,0x14000002u,0x52800000u,0xa9447bfdu,0xa9434ff4u,
    0xa94257f6u,0xa9415ff8u,0x910143ffu,0xd65f03c0u,0xaa1303e0u,0x94001e2du,
};
/* Replacement ARM64 handler:
 *   validate state 5; on first map require bit 0, size endpoint storage from
 *   the highest set bit, register endpoints 1..51, cache enumeration, ACK 1;
 *   on resume combine active(0) | (active(32)&0xfffff)<<32;
 *   send type-8 ACK; on success enter state 6 and apply pending power.
 * Uses final fields: enumerated +0x101, pending power +0x104. No beta fields.
 * BL relocations: +40 grow, +5c register, +84/+94 active, +d8 state,
 * +f8 power, +110 panic (hex offsets within this instruction template).
 * NOP at +a0 reserves the slot after combining the two active pages.
 */
static const uint32_t legacy_map[] = {
    0xa9bc57f6u,0xa9014ff4u,0xa9027bfdu,0x910083fdu,0xaa0003f3u,0xf9403a60u,
    0xb940d408u,0x7100151fu,0x54000761u,0x39440668u,0x350002a8u,0x36000701u,
    0x9240cc35u,0xdac012a8u,0x52800809u,0x4b080121u,0x94000000u,0x52800034u,
    0xd341feb5u,0xb4000115u,0x36000095u,0xf9403a60u,0x2a1403e1u,0x94000000u,
    0x11000694u,0xd341feb5u,0x17fffff9u,0x52800028u,0x39040668u,0xd2800035u,
    0x1400000bu,0xaa1303e0u,0x52800001u,0x94000000u,0x2a0003f5u,0xaa1303e0u,
    0x52800401u,0x94000000u,0x12004c00u,0xaa0082b5u,0xd503201fu,0xd2e01008u,
    0xaa150108u,0xf9001be8u,0xf9400268u,0xf9407508u,0x9100c3e1u,0xaa1303e0u,
    0xd2800002u,0x52800023u,0xd63f0100u,0x35000180u,0xf9403a60u,0x528000c1u,
    0x94000000u,0xb9410668u,0x35000068u,0x52800000u,0x14000005u,0x7100051fu,
    0x1a9f17e1u,0xaa1303e0u,0x94000000u,0xa9427bfdu,0xa9414ff4u,0xa8c457f6u,
    0xd65f03c0u,0xaa1303e0u,0x94000000u,
};

/* Validate the cold error path against its diagnostic string. */
static uint64_t diagnostic(uint64_t cold) {
    static const char text[]="\"RTBuddy(%s)::%s \" \"Incompatible protocol version: %s=[%x,%x] kext=%x\" \"\\n%s\"";
    uint64_t begin=offset(cold,0xf0,1), result=0;
    unsigned hits=0;
    for(uint64_t o=begin;o<begin+0xf0-8;o+=4) {
        uint32_t w=u32(o), add=u32(o+4);
        if((w&0x9f00001fu)!=0x90000000u ||
           (add&0xffc003ffu)!=0x91000000u) continue; /* ADRP x0; ADD x0,x0 */
        uint32_t imm=((w>>29)&3)|(((w>>5)&0x7ffff)<<2);
        uint64_t a=(va(o)&~UINT64_C(4095))+(uint64_t)(signed_bits(imm,21)*4096)+((add>>10)&4095);
        uint64_t str=offset(a,sizeof(text),0);
        if(memcmp(data+str,text,sizeof(text))) continue;
        /* This exact error-argument sequence occurs just before the format load. */
        if(o<begin+24) die("truncated hello diagnostic arguments");
        int args_old=u32(o-20)==0xa901a7e8u && u32(o-16)==0xa902d7eau;
        int args_145=u32(o-20)==0xa902d3eau && u32(o-16)==0xa901a7e8u;
        if(u32(o-24)!=0x5280016au || (!args_old && !args_145))
            die("unexpected hello diagnostic arguments");
        result=o-24; hits++;
    }
    if(hits!=1) die("RTBuddy diagnostic cross-reference missing or ambiguous");
    return result;
}
/* Decode an ADRP/ADD address pair without assuming a kernel base. */
static uint64_t pair_address_as(uint64_t o,unsigned reg,unsigned dest) {
    uint32_t w=u32(o), a=u32(o+4);
    if((w&0x9f00001fu)!=(0x90000000u|reg) ||
       (a&0xffc003ffu)!=(0x91000000u|(reg<<5)|dest))
        die("unexpected diagnostic address reference");
    uint32_t imm=((w>>29)&3)|(((w>>5)&0x7ffff)<<2);
    return (va(o)&~UINT64_C(4095))+
        (uint64_t)(signed_bits(imm,21)*4096)+((a>>10)&4095);
}
static uint64_t pair_address(uint64_t o,unsigned reg) { return pair_address_as(o,reg,reg); }
/* Keep the failed-map panic, but expose address, length and mailbox history.
 * The wrapper spills length at parent SP+0x10 and address at SP+0x18.
 * This is diagnostic only: no map checks or return values are changed.
 */
static uint64_t memory_diagnostic(uint64_t debug,int modern145) {
    static const uint32_t wrapper[]={
        0xd10103ff,0xa9024ff4,0xa9037bfd,0x9100c3fd,0xaa0003f3,
        0xa90107e2,0xf90007ff,0xf9400008,0xf942a508,0xd63f0100,
        0xf9400008,0xf9407508};
    static const char oldtext[]=
        "RTBuddySlaveMemory *RTBuddy::slaveMemoryFromIOPPhys(IOPhysicalAddress, IOByteCount)";
    static const char newtext[]=
        "RTBuddy map addr=%llx size=%llx\n%s";
    static const uint32_t code[]={
        0xa94127e8, /* ldp x8,x9,[sp,#0x10]: length,address */
        0xd10103ff,0xa9037bfd,0x9100c3fd, /* frame */
        0xa90023e9, /* variadic address,length; X0 still holds RTBuddy */
        0x94000000,0xf9000be0, /* debugInfo(self); third argument = string */
        0x90000000,0x91000000,0x94000000,0xd4200000};
    uint64_t w=find_pattern(wrapper,COUNT(wrapper));
    /* Validate the rest of the wrapper around its relocatable callback pair. */
    static const uint32_t tail[]={
        0x910063e2,0x910043e3,0x910023e4,0xd2800005,0xd63f0100,
        0xf94007e0,0xb40000a0,0xa9437bfd,0xa9424ff4,0x910103ff,
        0xd65f03c0,0xaa1303e0};
    offset(va(w),108,1);
    for(size_t i=0;i<COUNT(tail);i++) if(u32(w+56+4*i)!=tail[i])
        die("unexpected slave-memory wrapper");
    pair_address(w+48,1);
    uint64_t c=offset(target(w+104),100,1);
    unsigned line=modern145?56:60,fn=modern145?60:64,simple=modern145?68:72;
    if(u32(c)!=0xd10103ff || u32(c+4)!=0xa9037bfd ||
       u32(c+8)!=0x9100c3fd || u32(c+12)!=0xf9406000 ||
       u32(c+16)!=0xb5000080 ||
       (!modern145 && u32(c+56)!=0xf90013e9) ||
       (modern145 && (u32(c+76)!=0xa901b3e9 || u32(c+80)!=0xa900abeb || u32(c+84)!=0xf90003e8)) ||
       (u32(c+line)&0xffe0001fu)!=0x52800009u)
        die("unexpected failed-map panic layout");
    /* W9 holds a diagnostic source line, not protocol data. It changes from
     * 2384 to 2394 in 14.1; validate its MOV form and the referenced assertion
     * instead of treating a source-line number as a build identity check.
     */
    uint64_t assertion=offset(pair_address_as(c+48,9,modern145?12:9),7,0);
    uint64_t function=offset(pair_address(c+simple,11),22,0);
    if(memcmp(data+assertion,"buffer",7) ||
       memcmp(data+function,"slaveMemoryFromIOPPhys",22))
        die("unexpected failed-map assertion context");
    uint64_t fmt=pair_address(c+fn,10), f=offset(fmt,sizeof(oldtext),0);
    if(memcmp(data+f,oldtext,sizeof(oldtext)) || sizeof(newtext)>sizeof(oldtext))
        die("unexpected failed-map diagnostic string");
    uint64_t panic=target(c+96);
    /* Encode the new format load at the new instruction location. */
    int64_t pages=(int64_t)((fmt&~UINT64_C(4095))-(va(c+28)&~UINT64_C(4095)))/4096;
    if(pages<-(INT64_C(1)<<20) || pages>=(INT64_C(1)<<20)) die("ADRP out of range");
    for(size_t i=0;i<25;i++) put32(c+4*i,i<COUNT(code)?code[i]:0xd503201f);
    uint32_t imm=(uint32_t)pages&0x1fffff;
    put32(c+28,0x90000000u|((imm&3)<<29)|((imm>>2)<<5));
    put32(c+32,0x91000000u|((uint32_t)(fmt&4095)<<10));
    relocate(c+20,debug);
    relocate(c+36,panic);
    memset(data+f,0,sizeof(oldtext));
    memcpy(data+f,newtext,sizeof(newtext));
    if(sizeof(oldtext)-sizeof(newtext)<34) die("no room for legacy endpoint table");
    return f+sizeof(newtext);
}
/* Reuse the now-unused end of that validated diagnostic string for a larger
 * byte jump table. The original factory code and every case body stay in place.
 * Old 5..30 are application endpoints; special 31/32/33 became 6/7/8 in v11.
 */
static void legacy_factory(uint64_t reg_va,uint64_t table,int modern145) {
    uint64_t r=offset(reg_va,0x1b0,1);
    static const uint32_t first[]={0xd10183ff,0xa9025ff8,0xa90357f6,
        0xa9044ff4,0xa9057bfd,0x910143fd,0xaa0103f4,0xaa0003f3};
    for(size_t i=0;i<COUNT(first);i++) if(u32(r+4*i)!=first[i])
        die("unexpected endpoint factory prologue");
    unsigned delta=modern145?4:0;
    if(modern145 && u32(r+48)!=0xa900ffff) die("unexpected factory stack initialization");
    uint64_t dispatch=r+delta;
    if(u32(dispatch+48)!=0x7100203f || u32(dispatch+52)!=0x540002e8 ||
       u32(dispatch+56)!=0x2a1403e8 || u32(dispatch+68)!=0x1000008a ||
       u32(dispatch+72)!=0x3868692b || u32(dispatch+76)!=0x8b0b094a ||
       u32(dispatch+80)!=0xd61f0140) die("unexpected endpoint factory dispatch");
    uint64_t t=offset(pair_address(dispatch+60,9),9,0);
    static const unsigned char original[]={0,69,122,138,155,15,35,88,106};
    if(memcmp(data+t,original,sizeof(original))) die("unexpected endpoint case table");
    /* Validate constructor endpoint arguments before changing any of them. */
    uint64_t c32=offset(target(dispatch+84+original[7]*4+4),0x50,1);
    uint64_t c33=offset(target(dispatch+84+original[8]*4+4),0x38,1);
    uint64_t i33=offset(target(c33+0x34),0x38,1);
    if(u32(dispatch+0x128)!=0x528000c1 || u32(c32+0x4c)!=0x528000e4 ||
       u32(i33+0x30)!=0x52800105) die("unexpected special endpoint IDs");
    /* The generic service name also changed with the application base:
     * final formats role + Endpoint + (id-31), legacy uses (id-5).
     * ASPStorage matches ANSEndpoint1, so id 6 must produce that exact name.
     */
    if(u32(dispatch+0x90)!=0xaa1303e0 || u32(dispatch+0x94)!=0xaa1403e1)
        die("unexpected generic endpoint service path");
    uint64_t service=offset(target(dispatch+0x98),0x3c,1);
    if(u32(service)!=0xa9bd57f6 || u32(service+4)!=0xa9014ff4 ||
       u32(service+8)!=0xa9027bfd || u32(service+0x30)!=0xaa1303e0 ||
       u32(service+0x34)!=0xaa1403e1) die("unexpected generic endpoint service constructor");
    uint64_t name=offset(target(service+0x38),0x5c,1);
    static const uint32_t name_prefix[]={0xd100c3ff,0xa9014ff4,0xa9027bfd,
        0x910083fd,0x51007c33,0xf9400008,0xf9408d08};
    for(size_t i=0;i<COUNT(name_prefix);i++) if(u32(name+4*i)!=name_prefix[i])
        die("unexpected application endpoint naming function");
    uint64_t role=offset(pair_address(name+0x1c,1),5,0);
    uint64_t formatter=offset(target(name+0x48),0x28,1);
    uint64_t format=offset(pair_address(formatter+0x20,19),13,0);
    if(memcmp(data+role,"role",5) || memcmp(data+format,"%sEndpoint%u",13) ||
       u32(name+0x44)!=0xa9004fe0) die("unexpected application endpoint name format");
    for(unsigned i=0;i<34;i++)
        data[table+i]=i<5?original[i]:(i>=31?original[i-25]:original[5]);
    put32(dispatch+48,0x7100843f); /* cmp w1,#33 */
    uint64_t from=va(dispatch+60)&~UINT64_C(4095), to=va(table)&~UINT64_C(4095);
    uint64_t distance=to>=from?to-from:from-to;
    if(distance>=(UINT64_C(1)<<32)) die("endpoint table ADRP out of range");
    int64_t pages=(int64_t)(distance/4096); if(to<from) pages=-pages;
    uint32_t imm=(uint32_t)pages&0x1fffff;
    put32(dispatch+60,0x90000009u|((imm&3)<<29)|((imm>>2)<<5));
    put32(dispatch+64,0x91000129u|((uint32_t)(va(table)&4095)<<10));
    put32(dispatch+0x128,0x528003e1); /* mov w1,#31 */
    put32(c32+0x4c,0x52800404); /* mov w4,#32 */
    put32(i33+0x30,0x52800425); /* mov w5,#33 */
    put32(name+0x10,0x51001433); /* sub w19,w1,#5: endpoint 6 -> Endpoint1 */
}
int main(int argc,char **argv) {
    if(argc!=3) { fprintf(stderr,"Usage: %s input.raw output.raw\n",argv[0]); return 2; }
    int fd=open(argv[1],O_RDONLY);
    if(fd<0) die("cannot open input");
    struct stat st;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size<32 ||
       (uintmax_t)st.st_size>SIZE_MAX) die("invalid input file");
    length=(size_t)st.st_size;
    data=malloc(length);
    if(!data) die("out of memory");
    size_t got=0;
    while(got<length) {
        size_t chunk=length-got; if(chunk>1048576) chunk=1048576;
        ssize_t n=read(fd,data+got,chunk);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) die("input read failed");
        got+=(size_t)n;
    }
    if(close(fd)) die("input close failed");
    macho();
    uint64_t h=0,h145=0,m=0,m145=0;
    size_t nh=pattern_hits(hello_pattern,COUNT(hello_pattern),&h);
    size_t nh145=pattern_hits(hello_pattern_145,COUNT(hello_pattern_145),&h145);
    size_t nm=pattern_hits(map_pattern,COUNT(map_pattern),&m);
    size_t nm145=pattern_hits(map_pattern_145,COUNT(map_pattern_145),&m145);
    if(nh+nh145!=1 || nm+nm145!=1 || nh!=nm)
        die("unsupported, mixed, ambiguous or already modified RTBuddy layout; no output written");
    int modern145=nh145==1;
    if(modern145) { h=h145; m=m145; }
    size_t map_words=modern145?COUNT(map_pattern_145):COUNT(map_pattern);
    uint64_t state=target(h+21*4);
    if(state!=target(m+(modern145?55:56)*4)) die("inconsistent state helper references");
    uint64_t active=target(m+19*4), grow=target(m+24*4);
    uint64_t reg=target(m+30*4), power=target(m+(modern145?61:62)*4), panic=target(m+(modern145?71:72)*4);
    /* Active-page reader must be the analyzed 32-entry endpoint-state query. */
    static const uint32_t active_pat[]={
        0xa9bc5ff8,0xa90157f6,0xa9024ff4,0xa9037bfd,0x9100c3fd,
        0xaa0103f3,0xaa0003f5,0x52800014,0x52800016,0x52800037};
    uint64_t ap=offset(active,sizeof(active_pat),1);
    for(size_t i=0;i<COUNT(active_pat);i++) {
        uint32_t expected=active_pat[i];
        /* 14.5 exchanges two independent zero initializations. */
        if(modern145 && i==7) expected=0x52800016;
        if(modern145 && i==8) expected=0x52800014;
        if(u32(ap+4*i)!=expected) die("unexpected active-endpoint helper");
    }
    if(modern145 && u32(offset(active+0x4c,4,1))!=0x2a140114)
        die("unexpected active-endpoint bit accumulation");
    uint64_t hello_cold=target(h+48*4);
    uint64_t d=diagnostic(hello_cold);
    /* Follow the original hello panic's debug-string helper to its function.
     * The compiler outlined a global-name store followed by a tail B.
     */
    uint64_t debug=target(offset(hello_cold+0xac,4,1));
    if(!modern145) {
        uint64_t stub=offset(debug,8,1);
        if(u32(stub)!=0xf90002c8 || (u32(stub+4)&0xfc000000u)!=0x14000000u)
            die("unexpected RTBuddy debug-info thunk");
        debug=va(stub+4)+(uint64_t)(signed_bits(u32(stub+4),26)*4);
    }
    uint64_t db=offset(debug,16,1);
    if(u32(db)!=0xd10103ff || u32(db+4)!=0xa9024ff4 ||
       u32(db+8)!=0xa9037bfd || u32(db+12)!=0x9100c3fd)
        die("unexpected RTBuddy debug-info function");
    if(modern145 && u32(db+20)!=0xa900ffff) die("unexpected debug-info initialization");
    uint64_t factory_table=memory_diagnostic(debug,modern145);
    legacy_factory(reg,factory_table,modern145);
    /* Legacy major 10, minor 3; preserve the range check and error path. */
    put32(h+15*4,0x71000d1f); /* cmp w8,#3: minimum <= minor 3 */
    put32(h+18*4,0x7100291f); /* cmp w8,#10: legacy major must match */
    put32(h+19*4,(u32(h+19*4)&~15u)|1u); /* b.ne, same failure target */
    put32(h+28*4,0xd2800069); /* mov x9,#3 */
    put32(h+29*4,0xf2a00149); /* movk x9,#10,lsl #16 */
    put32(d,0x5280014a);     /* error diagnostic: kext=a */
    for(size_t i=0;i<COUNT(legacy_map);i++) put32(m+4*i,legacy_map[i]);
    if(COUNT(legacy_map)>map_words) die("legacy map handler exceeds original function");
    for(size_t i=COUNT(legacy_map);i<map_words;i++) put32(m+4*i,0xd503201f);
    relocate(m+0x40,grow); relocate(m+0x5c,reg);
    relocate(m+0x84,active); relocate(m+0x94,active);
    relocate(m+0xd8,state); relocate(m+0xf8,power); relocate(m+0x110,panic);
    /* Exclusive creation prevents in-place edits and accidental overwrites. */
    fd=open(argv[2],O_WRONLY|O_CREAT|O_EXCL,0644);
    if(fd<0) die("cannot create output (it must not already exist)");
    size_t done=0; int failed=0;
    while(done<length) {
        size_t chunk=length-done; if(chunk>1048576) chunk=1048576;
        ssize_t n=write(fd,data+done,chunk);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) { failed=1; break; }
        done+=(size_t)n;
    }
    if(!failed && fsync(fd)) failed=1;
    if(close(fd)) failed=1;
    if(failed) { unlink(argv[2]); die("output write failed; incomplete output removed"); }
    printf("Patched RTBuddy legacy hello, endpoint map, endpoint IDs/names, and failed-map diagnostics.\n"
           "hello: file +0x%llx; endpoint map: file +0x%llx\n"
           "Output: %s (%zu bytes). Hardware boot validation still required.\n",
           (unsigned long long)h,(unsigned long long)m,argv[2],length);
    free(data); return 0;
}
