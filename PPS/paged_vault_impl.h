// Included inside namespace Vault to share the verified key envelope and nonce allocator.
#pragma once
static_assert(PageStore::CountLimit==Config::MAX_ENTRIES,"Client and store limits must agree");
static String uploadKey,uploadOwner,uploadRevision;
static uint64_t uploadUntil=0;
static size_t uploadCount=0;
static uint8_t uploadDigest[32]{},wantedDigest[32]{};
static void dropUpload(){
  if(uploadKey.length()&&stagingPages.used)sweepDue=true;
  wipe(uploadKey);wipe(uploadOwner);wipe(uploadRevision);uploadUntil=0;uploadCount=0;
  wipe(uploadDigest,32);wipe(wantedDigest,32);stagingPages.clear();
}
static void writeSerial(uint64_t value,uint8_t* out){
  for(int i=7;i>=0;i--){out[i]=uint8_t(value);value>>=8;}
}
static uint64_t readSerial(const uint8_t* data){
  uint64_t value=0;for(unsigned i=0;i<8;i++)value=(value<<8)|data[i];return value;
}
static bool descriptor(JsonVariantConst value,PageStore::Ref& ref){
  uint8_t raw[12];
  if(!str(value,24,24)||!Crypto::unhex(value.as<const char*>(),raw,sizeof(raw)))return false;
  ref={readSerial(raw),uint16_t(raw[8]*256+raw[9]),uint16_t(raw[10]*256+raw[11])};
  return true;
}
static bool manifestValid(JsonVariantConst doc){
  return doc.is<JsonObjectConst>()&&doc.size()==2&&doc["schema"]==3&&
    doc["pages"].is<JsonArrayConst>()&&doc["pages"].size()<=PageStore::PageLimit;
}
static bool readIndex(JsonVariantConst doc,PageStore::Index& index){
  index.clear();if(!manifestValid(doc))return false;
  for(auto v:doc["pages"].as<JsonArrayConst>()){
    PageStore::Ref r;
    if(!descriptor(v,r)||index.contains(r.serial)||!index.append(r))return false;
  }
  return true;
}
static bool makeManifest(const PageStore::Index& index,SecureJson& doc){
  doc["schema"]=3;auto pages=doc["pages"].to<JsonArray>();
  for(size_t i=0;i<index.used;i++){
    const auto& r=index.pages[i];uint8_t raw[12];
    writeSerial(r.serial,raw);raw[8]=uint8_t(r.rows>>8);raw[9]=uint8_t(r.rows);
    raw[10]=uint8_t(r.bytes>>8);raw[11]=uint8_t(r.bytes);
    String encoded=Crypto::hex(raw,sizeof(raw));
    if(encoded.length()!=24||!pages.add(encoded))return false;
  }
  return !doc.overflowed();
}
static void pagePath(uint64_t serial,char (&path)[20]){
  snprintf(path,sizeof(path),"/pg%08lx%08lx",static_cast<unsigned long>(uint32_t(serial>>32)),
           static_cast<unsigned long>(uint32_t(serial)));
}
static bool pageName(const char* name,uint64_t& serial){
  if(!name)return false;if(*name=='/')++name;
  if(strncmp(name,"pg",2)||strlen(name)!=18)return false;
  uint8_t raw[8];if(!Crypto::unhex(name+2,raw,8))return false;
  serial=readSerial(raw);return true;
}
class PageIO {
  const Header& envelope_;const uint8_t* key_;
  void parameters(const PageStore::Ref& r,uint8_t (&iv)[12],uint8_t (&aad)[20])const{
    memcpy(iv,"PPS3",4);writeSerial(r.serial,iv+4);memcpy(aad,envelope_.uuid,16);
    aad[16]=uint8_t(r.rows>>8);aad[17]=uint8_t(r.rows);aad[18]=uint8_t(r.bytes>>8);aad[19]=uint8_t(r.bytes);
  }
 public:
  PageIO(const Header& envelope,const uint8_t* key):envelope_(envelope),key_(key){}
  Outcome get(const PageStore::Ref& r,Bytes& plaintext){
    PpsMemory::Attempt memory;char path[20];pagePath(r.serial,path);
    File f=SPIFFS.open(path,"r");
    if(!f||f.size()!=size_t(r.bytes)+16)return Outcome::Corrupt;
    Secret<16> tag;Secret<32> sub;uint8_t iv[12],aad[20];parameters(r,iv,aad);
    if(!plaintext.resize(r.bytes))return Outcome::NoMemory;
    if(f.read(tag.data,16)!=16||f.read(plaintext.data(),r.bytes)!=r.bytes)return Outcome::Storage;
    f.close();
    if(!Crypto::subkey(key_,"PPS v4 page",sub.data)||
       !Crypto::openInto(sub.data,256,iv,12,aad,20,plaintext.data(),r.bytes,plaintext.data(),tag.data))
      return memory.failed()?Outcome::NoMemory:Outcome::Corrupt;
    return Outcome::Ok;
  }
  Outcome put(PageStore::Ref& r,const uint8_t* plain){
    PpsMemory::Attempt memory;
    const size_t total=SPIFFS.totalBytes(),used=SPIFFS.usedBytes();
    if(used+size_t(r.bytes)+16384>total-total/4)return Outcome::NoSpace;
    uint8_t iv[12],aad[20];if(!nextNonce(envelope_,iv))return Outcome::Storage;
    r.serial=readSerial(iv+4);parameters(r,iv,aad);char path[20];pagePath(r.serial,path);
    if(SPIFFS.exists(path))return Outcome::Storage;
    Secret<32> sub;Secret<16> tag;Bytes data;
    if(!Crypto::subkey(key_,"PPS v4 page",sub.data)||
       !Crypto::seal(sub.data,256,iv,12,aad,20,plain,r.bytes,data,tag.data))
      return memory.failed()?Outcome::NoMemory:Outcome::Storage;
    File f=SPIFFS.open(path,"w");if(!f)return Outcome::Storage;
    bool ok=f.write(tag.data,16)==16&&f.write(data.data(),r.bytes)==r.bytes;f.flush();f.close();
    if(!ok)return Outcome::Storage;
    Outcome readback=get(r,data);
    if(readback!=Outcome::Ok)return readback;
    return Crypto::equal(plain,data.data(),r.bytes)?Outcome::Ok:Outcome::Storage;
  }
};
static Outcome checkAllPages(const PageStore::Index& index,const Header& h,const uint8_t* key){
  PageIO io(h,key);Bytes data;
  for(size_t i=0;i<index.used;i++){
    auto ref=index.pages[i];Outcome r=io.get(ref,data);if(r!=Outcome::Ok)return r;
    r=PageStore::visit(data.data(),data.size(),ref.rows,[](size_t,const uint8_t* p,size_t n){
      return JsonSyntax(p,n).valid()?Outcome::Ok:Outcome::Corrupt;
    });
    if(r!=Outcome::Ok)return r;
  }
  return Outcome::Ok;
}
static bool protectedIndex(const char* path,const Journal::Ref& ref,PageStore::Index& out){
  out.clear();if(!ref.generation)return true;
  Header h{};Bytes blob;
  if(!loadAt(path,ref,blob,&h))return false;
  if(h.version!=4)return true;
  SecureJson doc(Config::JSON_CAPACITY);
  return Crypto::equal(h.uuid,header.uuid,16)&&decode(blob,h,dataKey.data,doc)&&readIndex(doc.as<JsonVariantConst>(),out);
}
// Never collect on an unreadable root. Active imports are discarded explicitly before collection.
static bool removePageFiles(bool all){
  Bytes table;if(!all&&!table.resize(2*sizeof(PageStore::Index)))return false;
  PageStore::Index* previous=nullptr;PageStore::Index* backup=nullptr;
  if(!all){
    previous=new(table.data()) PageStore::Index{};
    backup=new(table.data()+sizeof(PageStore::Index)) PageStore::Index{};
    if(!protectedIndex(slotPath(head.previous.slot),head.previous,*previous))return false;
    if(meta.isKey("importRef")){
      Journal::Ref ref{};
      if(meta.getBytesLength("importRef")!=sizeof(ref)||meta.getBytes("importRef",&ref,sizeof(ref))!=sizeof(ref)||
         ref.slot>1||!protectedIndex(importSlot(ref.slot),ref,*backup))return false;
    }
  }
  for(;;){
    File dir=SPIFFS.open("/");if(!dir||!dir.isDirectory())return false;
    uint64_t remove[16];size_t count=0;
    for(File f=dir.openNextFile();f;f=dir.openNextFile()){
      uint64_t id;bool candidate=pageName(f.name(),id);f.close();
      if(candidate&&(all||(!currentPages.contains(id)&&!previous->contains(id)&&!backup->contains(id)))){
        remove[count++]=id;if(count==16)break;
      }
    }
    dir.close();
    for(size_t i=0;i<count;i++){char path[20];pagePath(remove[i],path);if(!SPIFFS.remove(path))return false;}
    if(count<16)return true;
  }
}
static void collectBeforeWrite(){
  dropUpload();
  if(sweepDue||changesSinceSweep>=12||SPIFFS.usedBytes()>SPIFFS.totalBytes()*2/3){
    if(removePageFiles(false)){changesSinceSweep=0;sweepDue=false;}
  }
}
static Outcome publishPages(const PageStore::Index& next){
  SecureJson doc(Config::JSON_CAPACITY);
  if(!makeManifest(next,doc))return Outcome::NoMemory;
  if(!commit(doc,header,dataKey.data))return last;
  currentPages=next;pagesReady=true;changesSinceSweep++;return Outcome::Ok;
}
static Outcome appendJson(PageStore::Writer<PageIO,Bytes>& writer,JsonVariantConst e){
  Bytes bytes;if(!serializeVariantChecked(e,bytes,PageStore::MaxRowBytes))return Outcome::NoMemory;
  size_t n=bytes.size()-1;
  if(!JsonSyntax(bytes.data(),n).valid())return Outcome::Invalid;
  return writer.add(bytes.data(),n);
}
static bool prepareIndex(const SecureJson& source,PageStore::Index& next){
  if(source["schema"]==3)return readIndex(source.as<JsonVariantConst>(),next)||failure(Outcome::Corrupt);
  next.clear();PageIO io(header,dataKey.data);PageStore::Writer<PageIO,Bytes> writer(io,next);
  for(auto row:source["entries"].as<JsonArrayConst>()){
    Outcome r=appendJson(writer,row);if(r!=Outcome::Ok)return failure(r);
  }
  Outcome r=writer.flush();if(r!=Outcome::Ok)return failure(r);
  auto original=source["entries"].as<JsonArrayConst>();
  if(next.rows!=original.size())return failure(Outcome::Corrupt);
  size_t ordinal=0;Bytes page,expected;
  for(size_t i=0;i<next.used;i++){
    auto ref=next.pages[i];r=io.get(ref,page);if(r!=Outcome::Ok)return failure(r);
    r=PageStore::visit(page.data(),page.size(),ref.rows,[&](size_t,const uint8_t* p,size_t n){
      if(!serializeVariantChecked(original[ordinal++],expected,PageStore::MaxRowBytes))return Outcome::NoMemory;
      return expected.size()==n+1&&Crypto::equal(expected.data(),p,n)?Outcome::Ok:Outcome::Corrupt;
    });
    if(r!=Outcome::Ok)return failure(r);
  }
  return true;
}
static bool openPages(SecureJson& source){
  if(header.version==4){
    if(!readIndex(source.as<JsonVariantConst>(),currentPages))return damaged();
    pagesReady=true;return true;
  }
  currentPages.clear();collectBeforeWrite();
  if(!prepareIndex(source,stagingPages))return false;
  source.clear();Outcome r=publishPages(stagingPages);
  return r==Outcome::Ok||failure(r);
}
size_t recordCount(){return pagesReady?currentPages.rows:0;}
size_t recordBytes(){return pagesReady?currentPages.bytes:0;}
using RowVisitor=Outcome(*)(void*,size_t,const uint8_t*,size_t);
Outcome rowsFrom(size_t offset,size_t limit,RowVisitor visitor,void* ctx){
  if(status!=State::Unlocked||!pagesReady)return Outcome::Unavailable;
  if(offset>currentPages.rows)return Outcome::Invalid;
  size_t within,slot=currentPages.locate(offset,within);PageIO io(header,dataKey.data);Bytes data;
  while(limit&&slot<currentPages.used){
    auto ref=currentPages.pages[slot++];Outcome r=io.get(ref,data);if(r!=Outcome::Ok)return r;
    r=PageStore::visit(data.data(),data.size(),ref.rows,[&](size_t i,const uint8_t* p,size_t n){
      if(i<within||!limit)return Outcome::Ok;
      limit--;return visitor(ctx,offset++,p,n);
    });
    if(r!=Outcome::Ok)return r;within=0;
  }
  return Outcome::Ok;
}
static Outcome decodeRow(void* ctx,size_t,const uint8_t* data,size_t n){
  PpsMemory::Attempt memory;auto& out=*static_cast<SecureJson*>(ctx);out.clear();
  return deserializeChecked(out,data,n)?Outcome::Ok:memory.failed()?Outcome::NoMemory:Outcome::Corrupt;
}
Outcome rowAt(size_t index,SecureJson& out){
  if(index>=recordCount())return Outcome::Conflict;
  return rowsFrom(index,1,decodeRow,&out);
}
Outcome listRows(size_t offset,size_t limit,SecureJson& response){
  response["total"]=recordCount();response["used_bytes"]=recordBytes();response["revision"]=revision();
  struct Summaries {SecureJson& response;JsonArray items;};
  Summaries summaries{response,response["items"].to<JsonArray>()};
  auto summary=[](void* ctx,size_t pos,const uint8_t* p,size_t n){
    auto& dest=*static_cast<Summaries*>(ctx);
    if(dest.response.allocatedBytes()>9000)return Outcome::Ok;
    SecureJson entry(16384);Outcome decoded=decodeRow(&entry,pos,p,n);
    if(decoded!=Outcome::Ok)return decoded;
    auto out=dest.items.add<JsonObject>();out["position"]=pos;
    return appendRecordSummary(out,entry.as<JsonObjectConst>())?Outcome::Ok:Outcome::NoMemory;
  };
  Outcome r=rowsFrom(offset,limit,summary,&summaries);
  return response.overflowed()||!response["revision"].as<JsonString>().size()?Outcome::NoMemory:r;
}
Outcome mutate(const char* action,size_t index,const char* expected,SecureJson& input){
  if(status!=State::Unlocked||!pagesReady)return Outcome::Unavailable;
  bool adding=!strcmp(action,"add"),deleting=!strcmp(action,"delete");
  if(adding)index=currentPages.rows;
  else{
    SecureJson old(16384);Outcome r=rowAt(index,old);if(r!=Outcome::Ok)return r;
    if(!expected||strcmp(old["id"].as<const char*>(),expected))return Outcome::Conflict;
  }
  Bytes replacement;
  if(!deleting){
    SecureJson wrapper(16384);wrapper["schema"]=2;auto entries=wrapper["entries"].to<JsonArray>();
    if(!entries.add(input["entry"]))return Outcome::NoMemory;
    JsonObject e=entries[0].as<JsonObject>();
    if(adding){
      if(e.size()!=4)return Outcome::Invalid;
      String id=Crypto::token(16);if(id.length()!=32)return Outcome::Unavailable;e["id"]=id;
    }else if(!str(e["id"],32,32)||strcmp(e["id"].as<const char*>(),expected))return Outcome::Invalid;
    if(wrapper.overflowed())return Outcome::NoMemory;
    if(!validate(wrapper.as<JsonVariantConst>()))return Outcome::Invalid;
    if(!serializeVariantChecked(e,replacement,PageStore::MaxRowBytes))return Outcome::NoMemory;
    if(!JsonSyntax(replacement.data(),replacement.size()-1).valid())return Outcome::Invalid;
  }
  input.clear();collectBeforeWrite();PageIO io(header,dataKey.data);
  Outcome r=PageStore::edit<PageIO,Bytes>(io,currentPages,stagingPages,index,
    deleting?nullptr:replacement.data(),deleting?0:replacement.size()-1);
  return r==Outcome::Ok?publishPages(stagingPages):r;
}
static bool transferMatches(const String& owner,const char* ticket){
  return uploadKey.length()==32&&uploadOwner==owner&&ticket&&strlen(ticket)==32&&
         Crypto::equal(uploadKey.c_str(),ticket,32)&&uint64_t(esp_timer_get_time()/1000)<uploadUntil&&
         uploadRevision==revision();
}
static void extendTransfer(){uploadUntil=uint64_t(esp_timer_get_time()/1000)+120000;}
Outcome startImport(const String& owner,size_t count,const char* digest,SecureJson& reply){
  if(status!=State::Unlocked||!pagesReady)return Outcome::Unavailable;
  if(count>PageStore::CountLimit)return Outcome::Invalid;
  Secret<32> expected;if(!Crypto::unhex(digest,expected.data,32))return Outcome::Invalid;
  collectBeforeWrite();uploadKey=Crypto::token(16);uploadOwner=owner;uploadRevision=revision();uploadCount=count;
  if(uploadKey.length()!=32||uploadOwner!=owner||!uploadRevision.length()){dropUpload();return Outcome::NoMemory;}
  memcpy(wantedDigest,expected.data,32);extendTransfer();reply["ticket"]=uploadKey;
  return reply.overflowed()?Outcome::NoMemory:Outcome::Ok;
}
Outcome importChunk(const String& owner,const char* ticket,size_t offset,JsonString wire,bool legacy){
  if(!transferMatches(owner,ticket)||offset!=stagingPages.rows)return Outcome::Conflict;
  SecureJson doc(Config::JSON_CAPACITY);
  if(!deserializeChecked(doc,reinterpret_cast<const uint8_t*>(wire.c_str()),wire.size())||
     !doc.is<JsonArray>()||doc.size()==0||doc.size()>PageStore::RowsPerPage||offset+doc.size()>uploadCount)
    return Outcome::Invalid;
  SecureJson converted(Config::JSON_CAPACITY);
  if(legacy){
    if(!importEntries(doc.as<JsonVariantConst>(),converted,true))return Outcome::Invalid;
  }else{
    converted["schema"]=2;converted["entries"]=doc.as<JsonArrayConst>();
    if(converted.overflowed())return Outcome::NoMemory;
    if(!validate(converted.as<JsonVariantConst>()))return Outcome::Invalid;
    for(auto e:converted["entries"].as<JsonArray>()){
      String id=Crypto::token(16);if(id.length()!=32)return Outcome::Unavailable;e["id"]=id;
    }
  }
  doc.clear();if(converted.overflowed())return Outcome::NoMemory;
  Bytes chained(wire.size()+32);if(!chained.valid())return Outcome::NoMemory;
  memcpy(chained.data(),uploadDigest,32);memcpy(chained.data()+32,wire.c_str(),wire.size());Secret<32> digest;
  if(!Crypto::hash(chained.data(),chained.size(),digest.data))return Outcome::Storage;chained.clear();
  const size_t pages=stagingPages.used,rows=stagingPages.rows,bytes=stagingPages.bytes;
  PageIO io(header,dataKey.data);PageStore::Writer<PageIO,Bytes> writer(io,stagingPages);
  Outcome r=Outcome::Ok;
  for(auto entry:converted["entries"].as<JsonArrayConst>()){r=appendJson(writer,entry);if(r!=Outcome::Ok)break;}
  if(r==Outcome::Ok)r=writer.flush();
  if(r!=Outcome::Ok){stagingPages.used=pages;stagingPages.rows=rows;stagingPages.bytes=bytes;sweepDue=true;return r;}
  memcpy(uploadDigest,digest.data,32);extendTransfer();return Outcome::Ok;
}
Outcome finishImport(const String& owner,const char* ticket){
  if(!transferMatches(owner,ticket))return Outcome::Conflict;
  if(stagingPages.rows!=uploadCount||!Crypto::equal(uploadDigest,wantedDigest,32))return Outcome::Invalid;
  Outcome r=checkAllPages(stagingPages,header,dataKey.data);
  if(r==Outcome::Ok)r=checkpointImport();
  if(r==Outcome::Ok)r=publishPages(stagingPages);
  if(r==Outcome::Ok)dropUpload();
  sweepDue=true;return r;
}
