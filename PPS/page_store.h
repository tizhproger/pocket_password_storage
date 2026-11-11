#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "outcome.h"

// The encrypted manifest authenticates the ordered page descriptors.
// Each decrypted page consists of little-endian lengths followed by UTF-8 record objects.
namespace PageStore {
constexpr size_t CountLimit=4096,PageLimit=256,RowsPerPage=24;
constexpr size_t TargetBytes=6144,MaxRowBytes=32768,MaxPageBytes=MaxRowBytes+2;
constexpr size_t DataLimit=960*1024;
struct Ref {uint64_t serial=0;uint16_t rows=0,bytes=0;};
struct Index {
  Ref pages[PageLimit]{};
  size_t used=0,rows=0,bytes=0;
  void clear(){used=rows=bytes=0;}
  bool append(Ref r){
    if(!r.serial||!r.rows||r.rows>RowsPerPage||r.bytes<3*r.rows||
       r.bytes>MaxPageBytes||(r.bytes>TargetBytes&&r.rows!=1)||
       used>=PageLimit||rows+r.rows>CountLimit||bytes+r.bytes>DataLimit)return false;
    pages[used++]=r;rows+=r.rows;bytes+=r.bytes;return true;
  }
  size_t locate(size_t ordinal,size_t& within)const{
    within=ordinal;
    for(size_t i=0;i<used;i++){if(within<pages[i].rows)return i;within-=pages[i].rows;}
    return used;
  }
  bool contains(uint64_t id)const{
    for(size_t i=0;i<used;i++)if(pages[i].serial==id)return true;
    return false;
  }
};

template<class Visit>
Outcome visit(const uint8_t* data,size_t length,size_t rows,Visit fn){
  size_t pos=0;
  for(size_t i=0;i<rows;i++){
    if(length-pos<2)return Outcome::Corrupt;
    size_t n=size_t(data[pos])|(size_t(data[pos+1])<<8);pos+=2;
    if(!n||n>MaxRowBytes||n>length-pos)return Outcome::Corrupt;
    Outcome r=fn(i,data+pos,n);
    if(r!=Outcome::Ok)return r;
    pos+=n;
  }
  return pos==length?Outcome::Ok:Outcome::Corrupt;
}

template<class IO,class Buffer>
class Writer {
  IO& io_;Index& dest_;Buffer buffer_;size_t size_=0,rows_=0;
 public:
  Writer(IO& io,Index& dest):io_(io),dest_(dest){}
  Outcome flush(){
    if(!rows_)return Outcome::Ok;
    if(dest_.used>=PageLimit||dest_.rows+rows_>CountLimit||dest_.bytes+size_>DataLimit)return Outcome::Invalid;
    Ref r{0,static_cast<uint16_t>(rows_),static_cast<uint16_t>(size_)};
    Outcome stored=io_.put(r,buffer_.data());
    if(stored!=Outcome::Ok)return stored;
    if(!dest_.append(r))return Outcome::Invalid;
    buffer_.resize(0);size_=rows_=0;return Outcome::Ok;
  }
  Outcome add(const uint8_t* data,size_t n){
    if(!n||n>MaxRowBytes)return Outcome::Invalid;
    if(rows_&&(rows_==RowsPerPage||size_+2+n>TargetBytes)){
      Outcome r=flush();if(r!=Outcome::Ok)return r;
    }
    size_t needed=size_+2+n;
    if(buffer_.size()<needed&&!buffer_.resize(needed>TargetBytes?needed:TargetBytes))return Outcome::NoMemory;
    uint8_t* target=buffer_.data()+size_;
    target[0]=uint8_t(n);target[1]=uint8_t(n>>8);memcpy(target+2,data,n);
    size_=needed;rows_++;return Outcome::Ok;
  }
};

// Rebuild just the affected page. Unchanged pages are shared by consecutive snapshots.
template<class IO,class Buffer>
Outcome edit(IO& io,const Index& current,Index& next,size_t ordinal,const uint8_t* replacement,size_t n){
  bool adding=ordinal==current.rows;
  if(ordinal>current.rows||(adding&&(!replacement||current.rows>=CountLimit)))return Outcome::Invalid;
  size_t within=0,slot=current.locate(ordinal,within);
  if(adding&&slot&&current.pages[slot-1].rows<RowsPerPage&&current.pages[slot-1].bytes+2+n<=TargetBytes)slot--;
  next.clear();
  for(size_t i=0;i<slot;i++)if(!next.append(current.pages[i]))return Outcome::Invalid;
  Writer<IO,Buffer> writer(io,next);
  if(slot<current.used){
    Buffer source;Ref r=current.pages[slot];Outcome got=io.get(r,source);
    if(got!=Outcome::Ok)return got;
    got=visit(source.data(),source.size(),r.rows,[&](size_t i,const uint8_t* p,size_t size){
      if(!adding&&i==within)return replacement?writer.add(replacement,n):Outcome::Ok;
      return writer.add(p,size);
    });
    if(got!=Outcome::Ok)return got;
  }
  if(adding){Outcome r=writer.add(replacement,n);if(r!=Outcome::Ok)return r;}
  Outcome r=writer.flush();if(r!=Outcome::Ok)return r;
  for(size_t i=slot+1;i<current.used;i++)if(!next.append(current.pages[i]))return Outcome::Invalid;
  return Outcome::Ok;
}
}
