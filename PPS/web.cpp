#include "web.h"
#include "pps_tls_override.h"
#include "web_assets.h"
#include "record_summary.h"
#include "app.h"
#include "pps_network.h"
#include "crypto.h"
#include <Preferences.h>
#include <lwip/sockets.h>
#include <esp_https_server.h>
#include <esp_idf_version.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509.h>
#include <mbedtls/ecp.h>
#include <mbedtls/version.h>
#ifdef ARDUINO_ARCH_ESP32
#include <esp_arduino_version.h>
#include <esp_system.h>
#endif
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <atomic>
namespace Web {
static Bytes certificate,privateKey;
static String certFingerprint;
static httpd_handle_t server=nullptr;
struct Job {httpd_req_t* request;SemaphoreHandle_t done;esp_err_t result;SecureJson* publicInput;};
static Job* pending=nullptr;
static bool accepting=false;
static portMUX_TYPE mux=portMUX_INITIALIZER_UNLOCKED;
static std::atomic<const char*> lastMemoryStage{"none"};
static std::atomic<const char*> lastMemorySavePhase{"none"};
static std::atomic<uint32_t> lastMemoryFailureCount{0};
static char bootMarker[9]="00000000";
#ifdef ARDUINO_ARCH_ESP32
static const char* resetReasonName(){
  switch(esp_reset_reason()){
    case ESP_RST_POWERON:return "power_on";
    case ESP_RST_EXT:return "external_reset";
    case ESP_RST_SW:return "software_reset";
    case ESP_RST_PANIC:return "panic";
    case ESP_RST_INT_WDT:return "interrupt_watchdog";
    case ESP_RST_TASK_WDT:return "task_watchdog";
    case ESP_RST_WDT:return "watchdog";
    case ESP_RST_DEEPSLEEP:return "deep_sleep";
    case ESP_RST_BROWNOUT:return "brownout";
    default:return "other";
  }
}
#endif
#ifdef ARDUINO_ARCH_ESP32
static std::atomic<size_t> lastMemoryFreeBytes{0},lastMemoryLargestBytes{0};
#endif
static bool identity(){
  Preferences p;if(!p.begin("ppstls",false))return false;
  if(p.isKey("identity")){
    size_t n=p.getBytesLength("identity");if(n<100||n>6000)return false;Bytes b(n);if(!b.valid()||p.getBytes("identity",b.data(),n)!=n)return false;
    uint16_t cn,kn;memcpy(&cn,b.data(),2);memcpy(&kn,b.data()+2,2);if(size_t(cn)+kn+4!=n||!cn||!kn)return false;
    if(!certificate.assign(b.begin()+4,b.begin()+4+cn)||!privateKey.assign(b.begin()+4+cn,b.end()))return false;
  }else{
    mbedtls_pk_context key;mbedtls_pk_init(&key);mbedtls_x509write_cert crt;mbedtls_x509write_crt_init(&crt);
    int rc=mbedtls_pk_setup(&key,mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if(!rc)rc=mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1,mbedtls_pk_ec(key),Crypto::rng,nullptr);
    Secret<16> randomSerial;if(!Crypto::random(randomSerial.data,16))rc=-1;randomSerial.data[0]=(randomSerial.data[0]&0x7f)|1;
    mbedtls_x509write_crt_set_version(&crt,MBEDTLS_X509_CRT_VERSION_3);mbedtls_x509write_crt_set_md_alg(&crt,MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt,&key);mbedtls_x509write_crt_set_issuer_key(&crt,&key);
    if(!rc)rc=PpsMbedTls::setSerial(&crt,randomSerial.data,16);
    if(!rc)rc=mbedtls_x509write_crt_set_subject_name(&crt,"CN=pps.local,O=PPS");
    if(!rc)rc=mbedtls_x509write_crt_set_issuer_name(&crt,"CN=pps.local,O=PPS");
    if(!rc)rc=mbedtls_x509write_crt_set_validity(&crt,"20260101000000","20360101000000");
    if(!rc)rc=mbedtls_x509write_crt_set_basic_constraints(&crt,0,-1);
    if(!rc)rc=mbedtls_x509write_crt_set_key_usage(&crt,MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    const unsigned char san[]={0x30,0x11,0x82,0x09,'p','p','s','.','l','o','c','a','l',0x87,0x04,192,168,4,1};
    if(!rc)rc=mbedtls_x509write_crt_set_extension(&crt,"\x55\x1d\x11",3,0,san,sizeof(san));
    Bytes buf(2048);if(!buf.valid())rc=-1;int cn=rc?rc:mbedtls_x509write_crt_der(&crt,buf.data(),buf.size(),Crypto::rng,nullptr);
    if(cn<=0||!certificate.assign(buf.end()-cn,buf.end()))rc=-1;
    int kn=rc?rc:mbedtls_pk_write_key_der(&key,buf.data(),buf.size());if(kn<=0||!privateKey.assign(buf.end()-kn,buf.end()))rc=-1;
    mbedtls_x509write_crt_free(&crt);mbedtls_pk_free(&key);if(rc)return false;
    uint16_t cs=certificate.size(),ks=privateKey.size();Bytes all(4+cs+ks);if(!all.valid())return false;memcpy(all.data(),&cs,2);memcpy(all.data()+2,&ks,2);memcpy(all.data()+4,certificate.data(),cs);memcpy(all.data()+4+cs,privateKey.data(),ks);
    p.putBytes("identity",all.data(),all.size());size_t n=p.getBytesLength("identity");if(n!=all.size())return false;
    Bytes check(n);if(!check.valid()||p.getBytes("identity",check.data(),n)!=n||!Crypto::equal(all.data(),check.data(),n))return false;
  }
  if(!PpsTls::selectCertificate(certificate,privateKey,Crypto::rng,nullptr)){
    Bytes().swap(certificate);Bytes().swap(privateKey);certFingerprint=String();
    return false;
  }
  mbedtls_x509_crt crt;mbedtls_x509_crt_init(&crt);mbedtls_pk_context key;mbedtls_pk_init(&key);
  bool ok=mbedtls_x509_crt_parse_der(&crt,certificate.data(),certificate.size())==0&&PpsMbedTls::parseKey(&key,privateKey.data(),privateKey.size(),Crypto::rng,nullptr)==0&&PpsMbedTls::checkPair(&crt.pk,&key,Crypto::rng,nullptr)==0;
  mbedtls_pk_free(&key);mbedtls_x509_crt_free(&crt);Secret<32> digest;
  if(!ok||!Crypto::hash(certificate.data(),certificate.size(),digest.data))return false;certFingerprint=Crypto::hex(digest.data,32);return certFingerprint.length()==64;
}
bool begin(){
#ifdef ARDUINO_ARCH_ESP32
  snprintf(bootMarker,sizeof(bootMarker),"%08lx",static_cast<unsigned long>(esp_random()));
#endif
  if(identity())return true;certificate.clear();privateKey.clear();wipe(certFingerprint);return false;
}
String fingerprint(){return certFingerprint;}
static String header(httpd_req_t* r,const char* name){
  size_t n=httpd_req_get_hdr_value_len(r,name);if(!n||n>1024)return String();Bytes b(n+1);if(!b.valid())return String();
  if(httpd_req_get_hdr_value_str(r,name,reinterpret_cast<char*>(b.data()),b.size())!=ESP_OK){PpsMemory::failed();return String();}
  String out(reinterpret_cast<char*>(b.data()));if(out.length()!=n){PpsMemory::failed();wipe(out);}return out;
}
static bool securityHeaders(httpd_req_t* r){
  return httpd_resp_set_hdr(r,"Cache-Control","no-store")==ESP_OK&&httpd_resp_set_hdr(r,"Pragma","no-cache")==ESP_OK&&httpd_resp_set_hdr(r,"X-Content-Type-Options","nosniff")==ESP_OK&&
    httpd_resp_set_hdr(r,"X-Frame-Options","DENY")==ESP_OK&&httpd_resp_set_hdr(r,"Referrer-Policy","no-referrer")==ESP_OK&&httpd_resp_set_hdr(r,"Connection","close")==ESP_OK&&
    httpd_resp_set_hdr(r,"Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")==ESP_OK;
}
static const char* statusText(int code){switch(code){case 200:return "200 OK";case 400:return "400 Bad Request";case 401:return "401 Unauthorized";case 403:return "403 Forbidden";case 404:return "404 Not Found";case 409:return "409 Conflict";case 413:return "413 Payload Too Large";case 429:return "429 Too Many Requests";case 503:return "503 Service Unavailable";case 507:return "507 Insufficient Storage";default:return "500 Internal Server Error";}}
static esp_err_t send(httpd_req_t* r,int code,const char* type,const void* p,size_t n){if(httpd_resp_set_status(r,statusText(code))!=ESP_OK||httpd_resp_set_type(r,type)!=ESP_OK)return ESP_FAIL;return httpd_resp_send(r,static_cast<const char*>(p),n);}
static esp_err_t noMemory(httpd_req_t* r,const char* stage="unclassified"){
  lastMemoryStage.store(stage,std::memory_order_relaxed);
  const bool savingStage=!strcmp(stage,"edit_commit")||!strcmp(stage,"import_commit");
  const char* phase=savingStage?Vault::savePhase():"not_a_save";
  lastMemorySavePhase.store(phase,std::memory_order_relaxed);
  lastMemoryFailureCount.store(PpsMemory::failures.load(std::memory_order_relaxed),std::memory_order_relaxed);
#ifdef ARDUINO_ARCH_ESP32
  lastMemoryFreeBytes.store(heap_caps_get_free_size(MALLOC_CAP_8BIT),std::memory_order_relaxed);
  lastMemoryLargestBytes.store(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT),std::memory_order_relaxed);
#endif
  httpd_resp_set_hdr(r,"X-PPS-Memory-Stage",stage);
  httpd_resp_set_hdr(r,"X-PPS-Save-Phase",phase);
  httpd_resp_set_hdr(r,"X-PPS-Boot-Marker",bootMarker);
  static const char failure[]="{\"ok\":false,\"error\":\"memory_unavailable\",\"message\":\"Low memory; close other connections, reload and check the result before retrying\"}";
  return send(r,503,"application/json; charset=utf-8",failure,sizeof(failure)-1);
}
class JsonChunkWriter final : public Print {
  httpd_req_t* request_;
  uint8_t chunk_[1024]{};
  size_t used_=0;
  bool healthy_=true;
  bool flushChunk(){
    if(!healthy_)return false;
    if(!used_)return true;
    const esp_err_t rc=httpd_resp_send_chunk(request_,reinterpret_cast<const char*>(chunk_),used_);
    wipe(chunk_,used_);used_=0;
    healthy_=rc==ESP_OK;
    return healthy_;
  }
 public:
  explicit JsonChunkWriter(httpd_req_t* request):request_(request){}
  ~JsonChunkWriter(){wipe(chunk_,sizeof(chunk_));}
  using Print::write;
  size_t write(uint8_t byte) override {return write(&byte,1);}
  size_t write(const uint8_t* data,size_t length) override {
    if(!healthy_||(!data&&length))return 0;
    size_t written=0;
    while(written<length){
      const size_t take=std::min(length-written,sizeof(chunk_)-used_);
      memcpy(chunk_+used_,data+written,take);used_+=take;written+=take;
      if(used_==sizeof(chunk_)&&!flushChunk())break;
    }
    return written;
  }
  bool finish(size_t expected,size_t actual){
    if(!healthy_||actual!=expected||!flushChunk())return false;
    return httpd_resp_send_chunk(request_,nullptr,0)==ESP_OK;
  }
};
static esp_err_t json(httpd_req_t* r,const SecureJson& doc,int code=200){
  PpsMemory::Attempt memory;Bytes b;if(!serializeChecked(doc,b,Config::REQUEST_MAX)){if(memory.failed())return noMemory(r);static const char failure[]="{\"ok\":false,\"error\":\"serialization_error\",\"message\":\"Response serialization failed\"}";return send(r,500,"application/json; charset=utf-8",failure,sizeof(failure)-1);}
  return send(r,code,"application/json; charset=utf-8",b.data(),b.size()-1);
}
static esp_err_t result(httpd_req_t* r,int code,const char* msg,const char* error=nullptr){
  SecureJson doc(1024);doc["ok"]=code==200;doc["message"]=msg;
  doc["error"]=error?error:code==200?"ok":code==400?"invalid_request":code==401?"session_expired":code==409?"revision_conflict":code==429?"rate_limited":code==500?"storage_error":"request_rejected";
  return json(r,doc,code);
}
static esp_err_t operation(httpd_req_t* r,Outcome outcome,const char* success){if(outcome==Outcome::NoMemory)return noMemory(r);return result(r,outcomeStatus(outcome),outcome==Outcome::Ok?success:outcomeCode(outcome),outcomeCode(outcome));}
static bool fields(JsonVariantConst doc,std::initializer_list<const char*> names){
  if(!doc.is<JsonObjectConst>()||doc.size()!=names.size())return false;
  for(auto name:names)if(doc[name].isUnbound())return false;return true;
}
static bool body(httpd_req_t* r,SecureJson& doc,size_t limit){
  String type=header(r,"Content-Type"),cl=header(r,"Content-Length");
  if(type!="application/json"&&strncmp(type.c_str(),"application/json;",17)!=0)return false;
  if(!cl.length()||cl.length()>6||header(r,"Transfer-Encoding").length())return false;
  size_t declared=0;for(size_t i=0;i<cl.length();i++){if(cl[i]<'0'||cl[i]>'9')return false;declared=declared*10+cl[i]-'0';}
  if(!declared||declared!=r->content_len||declared>limit)return false;
  Bytes b(declared);if(!b.valid())return false;size_t got=0;uint64_t deadline=App::now()+5000;
  while(got<b.size()&&App::now()<deadline){int n=httpd_req_recv(r,reinterpret_cast<char*>(b.data()+got),b.size()-got);if(n<=0)return false;got+=n;}
  return got==b.size()&&deserializeChecked(doc,b.data(),b.size())&&doc.is<JsonObject>();
}
static bool textField(JsonVariantConst v,size_t max){if(!v.is<const char*>())return false;auto s=v.as<JsonString>();return s.size()<=max&&s.size()==strlen(s.c_str());}
struct LoginPeer {
  uint8_t address[16]{};
  uint64_t last=0,until=0;
  uint8_t failures=0;
};
static LoginPeer* loginPeer(httpd_req_t* r){
  sockaddr_storage peer{};socklen_t length=sizeof(peer);
  if(getpeername(httpd_req_to_sockfd(r),reinterpret_cast<sockaddr*>(&peer),&length)!=0)return nullptr;
  uint8_t address[16]{};
  if(peer.ss_family==AF_INET){
    address[10]=address[11]=0xff;
    memcpy(address+12,&reinterpret_cast<sockaddr_in*>(&peer)->sin_addr,4);
  }
#if LWIP_IPV6
  else if(peer.ss_family==AF_INET6)memcpy(address,&reinterpret_cast<sockaddr_in6*>(&peer)->sin6_addr,16);
#endif
  else return nullptr;
  static LoginPeer clients[8];LoginPeer* oldest=&clients[0];
  uint64_t t=App::now();
  for(auto& client:clients){
    if(!memcmp(client.address,address,sizeof(address))){
      if(t-client.last>900000){client.failures=0;client.until=0;}
      client.last=t;return &client;
    }
    if(client.last<oldest->last)oldest=&client;
  }
  *oldest={};memcpy(oldest->address,address,sizeof(address));oldest->last=t;return oldest;
}
struct ExportLease {String ticket,owner,revision;uint64_t until=0;size_t next=0;};
static ExportLease exporting;
static void clearExport(){
  wipe(exporting.ticket);wipe(exporting.owner);wipe(exporting.revision);exporting.until=0;exporting.next=0;
}
static esp_err_t exportBatch(httpd_req_t* r,size_t offset){
  const size_t total=Vault::recordCount();
  if(offset>total)return operation(r,Outcome::Invalid,"");
  if(httpd_resp_set_status(r,"200 OK")!=ESP_OK||httpd_resp_set_type(r,"application/json; charset=utf-8")!=ESP_OK)return ESP_FAIL;
  JsonChunkWriter writer(r);
  struct Batch {JsonChunkWriter& writer;size_t count=0,bytes=0;bool filled=false;};
  Batch batch{writer};
  const char prefix[]="{\"items\":[";
  if(writer.write(reinterpret_cast<const uint8_t*>(prefix),sizeof(prefix)-1)!=sizeof(prefix)-1)return ESP_FAIL;
  auto sendRecord=[](void* ctx,size_t,const uint8_t* bytes,size_t size){
    auto& state=*static_cast<Batch*>(ctx);
    if(state.filled)return Outcome::Ok;
    if(state.count&&state.bytes+size>8192){state.filled=true;return Outcome::Ok;}
    if(state.count&&state.writer.write(uint8_t(','))!=1)return Outcome::Unavailable;
    if(state.writer.write(bytes,size)!=size)return Outcome::Unavailable;
    state.bytes+=size+(state.count?1:0);state.count++;return Outcome::Ok;
  };
  if(Vault::rowsFrom(offset,24,sendRecord,&batch)!=Outcome::Ok)return ESP_FAIL;
  char tail[80];int len=snprintf(tail,sizeof(tail),"],\"next\":%u,\"total\":%u}",unsigned(offset+batch.count),unsigned(total));
  if(len<0||size_t(len)>=sizeof(tail)||writer.write(reinterpret_cast<const uint8_t*>(tail),len)!=size_t(len))return ESP_FAIL;
  size_t size=sizeof(prefix)-1+batch.bytes+len;
  if(!writer.finish(size,size))return ESP_FAIL;
  exporting.next=offset+batch.count;
  if(exporting.next==total)clearExport();
  return ESP_OK;
}
static esp_err_t recordsView(httpd_req_t* r,const String& path,const SecureJson& input,const String& owner){
  if(path=="/api/export"){
    clearExport();exporting.ticket=Crypto::token(16);exporting.owner=owner;exporting.revision=Vault::revision();
    if(exporting.ticket.length()!=32||exporting.owner!=owner||!exporting.revision.length()){clearExport();return noMemory(r);}
    exporting.until=App::now()+Config::AUTOLOCK_MS;
    SecureJson out(1024);out["ticket"]=exporting.ticket;out["total"]=Vault::recordCount();return json(r,out);
  }
  if(path=="/api/record"){
    SecureJson record(16384);Outcome read=Vault::rowAt(input["position"].as<size_t>(),record);
    if(read!=Outcome::Ok)return operation(r,read,"");
    if(strcmp(record["id"].as<const char*>(),input["id"].as<const char*>()))return operation(r,Outcome::Conflict,"");
    return json(r,record);
  }
  SecureJson page(16384);Outcome listed=Vault::listRows(input["offset"].as<size_t>(),32,page);
  return listed==Outcome::Ok?json(r,page):operation(r,listed,"");
}
static esp_err_t dispatch(httpd_req_t* r,SecureJson* publicInput){
  PpsMemory::Attempt memory;if(!securityHeaders(r))return ESP_FAIL;
  String host=header(r,"Host"),origin=header(r,"Origin"),ip=Net::ip();if(memory.failed()||!ip.length())return noMemory(r);
  if(httpd_req_get_hdr_value_len(r,"Origin")>1024||httpd_req_get_hdr_value_len(r,"Host")>1024)return result(r,403,"Header too long");
  char ipHost[48],ipOrigin[64],ipOriginPort[68];snprintf(ipHost,sizeof(ipHost),"%s:443",ip.c_str());snprintf(ipOrigin,sizeof(ipOrigin),"https://%s",ip.c_str());snprintf(ipOriginPort,sizeof(ipOriginPort),"https://%s:443",ip.c_str());
  bool hostOK=host=="pps.local"||host=="pps.local:443"||host==ip||host==ipHost;
  bool originOK=!origin.length()||origin=="https://pps.local"||origin=="https://pps.local:443"||origin==ipOrigin||origin==ipOriginPort;
  if(!hostOK||!originOK)return result(r,403,"Host or Origin rejected");
  SecretString route(r->uri);if(memory.failed())return noMemory(r);const String& path=route.value;bool get=r->method==HTTP_GET;
  if(get){
    if(path=="/"||path=="/index.html"||path=="/login.html"||path=="/init.html"||path=="/settings.html")return send(r,200,"text/html; charset=utf-8",WEB_INDEX,sizeof(WEB_INDEX)-1);
    if(path=="/script.js")return send(r,200,"application/javascript; charset=utf-8",WEB_SCRIPT,sizeof(WEB_SCRIPT)-1);
    if(path=="/style.css")return send(r,200,"text/css; charset=utf-8",WEB_STYLE,sizeof(WEB_STYLE)-1);
    if(path=="/device.crt")return send(r,200,"application/pkix-cert",certificate.data(),certificate.size());
    if(path=="/api/status"){SecureJson out(1024);out["state"]=Vault::state()==Vault::State::Unlocked?"locked":Vault::stateName();return json(r,out);}
  }
  bool publicPost=!get&&(path=="/api/login"||path=="/api/setup");
  SecretString bearer(header(r,"Authorization"));SecretString token(!strncmp(bearer.value.c_str(),"Bearer ",7)?bearer.value.c_str()+7:"");
  if(memory.failed())return noMemory(r);
  if(!publicPost&&!App::authorized(token.value))return result(r,401,"Sign in required");
  bool simple=!get&&(path=="/api/logout"||path=="/api/lock"||path=="/api/touch"||path=="/api/apply");
  bool entry=!get&&(path=="/api/add"||path=="/api/edit");
  bool view=!get&&(path=="/api/list"||path=="/api/record"||path=="/api/export");
  bool known=get?(path=="/api/settings"||path=="/api/diagnostics"):(publicPost||simple||entry||view||path=="/api/export/page"||path=="/api/settings"||path=="/api/master"||path=="/api/restore"||path=="/api/import/start"||path=="/api/import/chunk"||path=="/api/import/finish"||path=="/api/delete");
  if(!known)return result(r,404,"Not found");
  size_t limit=entry||path=="/api/import/chunk"?Config::REQUEST_MAX:2048;
  size_t budget=get||publicPost?0:path=="/api/import/chunk"?Config::JSON_CAPACITY:entry?16384:6144;
  SecureJson privateInput(budget);
  SecureJson& input=publicInput?*publicInput:privateInput;
  if(!get&&!publicInput){
    if(r->content_len>limit)return result(r,413,"Request too large");
    if(!body(r,input,limit))return memory.failed()?noMemory(r,"request_body"):result(r,400,"Invalid JSON request");
  }
  if(publicPost){
    if(!textField(input["password"],128))return result(r,400,"Invalid password field");
    SecretString password(input["password"].as<const char*>());
    if(memory.failed())return noMemory(r);
    if(path=="/api/setup"){
      if(!fields(input.as<JsonVariantConst>(),{"password","code","legacy_password"})||
         !textField(input["code"],8)||!textField(input["legacy_password"],128))return result(r,400,"Invalid setup fields");
      if(App::waitSeconds(false))return operation(r,Outcome::Throttled,"");
      SecretString code(input["code"].as<const char*>()),legacy(input["legacy_password"].as<const char*>());
      if(memory.failed())return noMemory(r);
      bool ok=App::setup(password.value,code.value,legacy.value);
      return ok?result(r,200,"Setup complete; sign in"):memory.failed()?noMemory(r):result(r,403,"Setup failed","setup_failed");
    }
    if(!fields(input.as<JsonVariantConst>(),{"password","owner_code"})||!textField(input["owner_code"],16))return result(r,400,"Invalid login fields");
    SecretString owner(input["owner_code"].as<const char*>());
    if(memory.failed())return noMemory(r);
    LoginPeer* peer=loginPeer(r);
    if(peer&&App::now()<peer->until&&!App::ownerCodeMatches(owner.value))return operation(r,Outcome::Throttled,"");
    SecretString issued(App::login(password.value,owner.value));
    if(peer){
      if(issued.value.length()){peer->failures=0;peer->until=0;}
      else if(App::lastResult()==Outcome::Credentials){
        peer->failures=std::min<int>(peer->failures+1,9);
        peer->until=App::now()+std::min<uint32_t>(300000,1000u<<peer->failures);
      }
    }
    if(!issued.value.length())return operation(r,App::lastResult(),"");
    SecureJson out(512);out["token"]=issued.value;return json(r,out);
  }
  if(!App::authorized(token.value))return result(r,401,"Sign in required");
  // Add/edit are allowed in an authenticated, unexpired session. Keep step-up
  // master verification for destructive, bulk and network configuration actions.
  bool protectedWrite=!get&&(path=="/api/delete"||path=="/api/import/start"||path=="/api/settings"||path=="/api/apply"||path=="/api/export");
  bool confirmRead=path=="/api/record"&&!input["current_master"].isUnbound();
  if(protectedWrite||confirmRead){
    if(!textField(input["current_master"],128))return result(r,403,"Current master password required","reauth_required");
    SecretString master(input["current_master"].as<const char*>());
    if(memory.failed())return noMemory(r);
    Outcome verified=App::confirmMaster(master.value);
    if(verified!=Outcome::Ok)return operation(r,verified,"");
    input.remove("current_master");
    if(!App::authorized(token.value))return result(r,401,"Session expired");
  }
  App::webActivity(token.value);
  if(!get&&path=="/api/export/page"){
    if(!fields(input.as<JsonVariantConst>(),{"ticket","offset"})||!textField(input["ticket"],32)||
       !input["offset"].is<unsigned int>())return operation(r,Outcome::Invalid,"");
    if(exporting.ticket.length()!=32||input["ticket"].as<JsonString>().size()!=32||
       !Crypto::equal(exporting.ticket.c_str(),input["ticket"].as<const char*>(),32)||exporting.owner!=token.value||
       App::now()>=exporting.until||input["offset"].as<size_t>()!=exporting.next||exporting.revision!=Vault::revision())return operation(r,Outcome::Conflict,"");
    exporting.until=App::now()+Config::AUTOLOCK_MS;
    return exportBatch(r,input["offset"].as<size_t>());
  }
  if(view){
    bool list=path=="/api/list",record=path=="/api/record";
    bool shape=list?fields(input.as<JsonVariantConst>(),{"offset","revision"}):record?fields(input.as<JsonVariantConst>(),{"id","position","revision"}):fields(input.as<JsonVariantConst>(),{"revision"});
    if(!shape||!textField(input["revision"],64)||(list&&!input["offset"].is<unsigned int>())||
       (record&&(!textField(input["id"],32)||!input["position"].is<unsigned int>())))return result(r,400,"Invalid read request");
    bool first=list&&input["offset"].as<unsigned int>()==0&&input["revision"].as<JsonString>().size()==0;
    if(!first){
      String current=Vault::revision();if(!current.length())return noMemory(r);
      if(strcmp(current.c_str(),input["revision"].as<const char*>()))return operation(r,Outcome::Conflict,"");
    }
    if(record&&!App::allowRead(token.value,confirmRead))return result(r,403,"Confirm master password to read more records","reauth_required");
    return recordsView(r,path,input,token.value);
  }
  if(simple&&!fields(input.as<JsonVariantConst>(),{}))return result(r,400,"Unexpected fields");
  if(path=="/api/logout"&&!get){App::logout(token.value);return result(r,200,"Signed out");}
  if(path=="/api/diagnostics"&&get){
    SecureJson out(4096);out["firmware"]=Config::VERSION;out["arduinojson"]=ARDUINOJSON_VERSION;out["mbedtls"]=MBEDTLS_VERSION_STRING;
    out["tls_sdk_review_required"]=MBEDTLS_VERSION_NUMBER<0x03060700;out["max_entries"]=Config::MAX_ENTRIES;out["vault_max_bytes"]=PPS_VAULT_MAX_BYTES;out["json_budget_bytes"]=Config::JSON_CAPACITY;
    out["allocation_failures"]=PpsMemory::failures.load(std::memory_order_relaxed);
    out["heap_reserve_failures"]=PpsMemory::heapReserveFailures.load(std::memory_order_relaxed);
    out["largest_block_failures"]=PpsMemory::largestBlockFailures.load(std::memory_order_relaxed);
    out["json_budget_failures"]=PpsMemory::jsonBudgetFailures.load(std::memory_order_relaxed);
    out["malloc_failures"]=PpsMemory::mallocFailures.load(std::memory_order_relaxed);
    out["other_allocation_failures"]=PpsMemory::otherFailures.load(std::memory_order_relaxed);
    out["last_failed_allocation_bytes"]=PpsMemory::lastFailedAllocationBytes.load(std::memory_order_relaxed);
    out["last_allocation_failure_reason"]=PpsMemory::reasonName(static_cast<PpsMemory::FailureReason>(PpsMemory::lastFailureReason.load(std::memory_order_relaxed)));
    out["record_count"]=Vault::recordCount();out["record_bytes"]=Vault::recordBytes();
    out["vault_read_last_ms"]=Vault::readLastMillis();
    out["vault_read_peak_ms"]=Vault::readPeakMillis();
    out["vault_read_json_alloc_bytes"]=Vault::readJsonAllocatedBytes();
    out["vault_save_json_alloc_bytes"]=Vault::saveJsonAllocatedBytes();
    out["vault_save_serialized_bytes"]=Vault::saveSerializedBytes();
    out["vault_save_phase"]=Vault::savePhase();
    out["boot_marker"]=bootMarker;
    out["uptime_ms"]=millis();
#ifdef ARDUINO_ARCH_ESP32
    out["reset_reason_code"]=static_cast<int>(esp_reset_reason());
    out["reset_reason"]=resetReasonName();
#endif
    out["last_memory_response_stage"]=lastMemoryStage.load(std::memory_order_relaxed);
    out["last_memory_response_save_phase"]=lastMemorySavePhase.load(std::memory_order_relaxed);
    out["last_memory_response_allocation_failures"]=lastMemoryFailureCount.load(std::memory_order_relaxed);
#ifdef ARDUINO_ARCH_ESP32
    out["last_memory_response_heap_free"]=lastMemoryFreeBytes.load(std::memory_order_relaxed);
    out["last_memory_response_largest_block"]=lastMemoryLargestBytes.load(std::memory_order_relaxed);
#endif
#ifdef ARDUINO_ARCH_ESP32
    out["arduino_core"]=ESP_ARDUINO_VERSION_STR;out["esp_idf"]=esp_get_idf_version();out["heap_free"]=heap_caps_get_free_size(MALLOC_CAP_8BIT);out["heap_min"]=heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);out["heap_largest_block"]=heap_caps_get_largest_free_block(MALLOC_CAP_8BIT);
#endif
    return json(r,out);
  }
  if(path=="/api/lock"&&!get){App::lock();return result(r,200,"Locked");}
  if(path=="/api/touch"&&!get)return result(r,200,"OK");
  if(path=="/api/settings"){
    if(get){SecureJson out(4096);Net::settings(out);return json(r,out);}
    return operation(r,Net::save(input.as<JsonVariantConst>()),"Saved; apply separately");
  }
  if(path=="/api/apply"&&!get)return operation(r,Net::queueApply(),"Reconnecting; sign in again");
  if(path=="/api/master"&&!get){
    if(!fields(input.as<JsonVariantConst>(),{"old_password","new_password"})||!textField(input["old_password"],128)||!textField(input["new_password"],128))return result(r,400,"Invalid password fields");
    SecretString old(input["old_password"].as<const char*>()),next(input["new_password"].as<const char*>());if(memory.failed())return noMemory(r);return operation(r,App::changeMaster(old.value,next.value),"Password changed; all sessions locked");
  }
  if(path=="/api/restore"&&!get){
    if(!input["before_import"].is<bool>()||!fields(input.as<JsonVariantConst>(),{"revision","password","confirm_replace","before_import"})||!textField(input["revision"],64)||!textField(input["password"],128)||!input["confirm_replace"].is<bool>()||!input["confirm_replace"].as<bool>())return result(r,400,"Explicit confirmation and current password required");
    String currentRevision=Vault::revision();if(memory.failed())return noMemory(r);if(strcmp(input["revision"].as<const char*>(),currentRevision.c_str()))return operation(r,Outcome::Conflict,"");
    SecretString password(input["password"].as<const char*>());if(memory.failed())return noMemory(r);return operation(r,App::restorePrevious(password.value,input["before_import"].as<bool>()),"Previous data restored; all sessions locked");
  }
  if(!get&&path=="/api/import/chunk"){
    if(!fields(input.as<JsonVariantConst>(),{"ticket","offset","wire","legacy"})||!textField(input["ticket"],32)||
       !input["offset"].is<unsigned int>()||!textField(input["wire"],Config::VAULT_MAX+2)||!input["legacy"].is<bool>())return operation(r,Outcome::Invalid,"");
    return operation(r,Vault::importChunk(token.value,input["ticket"].as<const char*>(),input["offset"].as<size_t>(),input["wire"].as<JsonString>(),input["legacy"].as<bool>()),"Chunk staged");
  }
  if(!get&&path=="/api/import/finish"){
    if(!fields(input.as<JsonVariantConst>(),{"ticket"})||!textField(input["ticket"],32))return operation(r,Outcome::Invalid,"");
    return operation(r,Vault::finishImport(token.value,input["ticket"].as<const char*>()),"Imported");
  }
  if(!get&&(entry||path=="/api/delete"||path=="/api/import/start")){
    if(!textField(input["revision"],64))return operation(r,Outcome::Invalid,"");
    String current=Vault::revision();if(!current.length())return noMemory(r);
    if(strcmp(current.c_str(),input["revision"].as<const char*>()))return operation(r,Outcome::Conflict,"");
    if(path=="/api/import/start"){
      if(!fields(input.as<JsonVariantConst>(),{"revision","total","digest","confirm_replace"})||
         !input["total"].is<unsigned int>()||!textField(input["digest"],64)||!input["confirm_replace"].is<bool>()||
         !input["confirm_replace"].as<bool>())return operation(r,Outcome::Invalid,"");
      SecureJson reply(1024);Outcome started=Vault::startImport(token.value,input["total"].as<size_t>(),input["digest"].as<const char*>(),reply);
      return started==Outcome::Ok?json(r,reply):operation(r,started,"");
    }
    bool add=path=="/api/add",del=path=="/api/delete";
    bool shape=add?fields(input.as<JsonVariantConst>(),{"revision","entry"}):del?
      fields(input.as<JsonVariantConst>(),{"revision","position","id"}):fields(input.as<JsonVariantConst>(),{"revision","position","id","entry"});
    if(!shape||(!add&&(!input["position"].is<unsigned int>()||!textField(input["id"],32))))return operation(r,Outcome::Invalid,"");
    return operation(r,Vault::mutate(add?"add":del?"delete":"edit",input["position"].as<size_t>(),input["id"].as<const char*>(),input),"Saved");
  }
  return result(r,404,"Not found");
}
static esp_err_t enqueue(httpd_req_t* r){
  // Receive slow public bodies on the HTTP task, keeping UI and lock timers responsive.
  bool isPublic=r->method==HTTP_POST&&(!strcmp(r->uri,"/api/login")||!strcmp(r->uri,"/api/setup"));
  SecureJson publicInput(isPublic?4096:0);
  if(isPublic){
    if(r->content_len>2048||!body(r,publicInput,2048)){
      if(!securityHeaders(r))return ESP_FAIL;
      return result(r,400,"Invalid public request");
    }
  }
#if defined(configSUPPORT_STATIC_ALLOCATION) && (configSUPPORT_STATIC_ALLOCATION == 1)
  StaticSemaphore_t semaphoreStorage{};
  Job job{r,xSemaphoreCreateBinaryStatic(&semaphoreStorage),ESP_FAIL,isPublic?&publicInput:nullptr};
#else
  Job job{r,xSemaphoreCreateBinary(),ESP_FAIL,isPublic?&publicInput:nullptr};
#endif
  if(!job.done){
    PpsMemory::failed(PpsMemory::FailureReason::Other);
    if(!securityHeaders(r))return ESP_FAIL;
    return noMemory(r,"job_semaphore");
  }
  portENTER_CRITICAL(&mux);
  bool queued=accepting&&!pending;
  if(queued)pending=&job;
  portEXIT_CRITICAL(&mux);
  if(!queued){
#if !defined(configSUPPORT_STATIC_ALLOCATION) || (configSUPPORT_STATIC_ALLOCATION != 1)
    vSemaphoreDelete(job.done);
#endif
    if(!securityHeaders(r))return ESP_FAIL;
    return result(r,503,"Device busy; retry the request","device_busy");
  }
  xSemaphoreTake(job.done,portMAX_DELAY);
#if !defined(configSUPPORT_STATIC_ALLOCATION) || (configSUPPORT_STATIC_ALLOCATION != 1)
  vSemaphoreDelete(job.done);
#endif
  return job.result;
}
bool start(){
  if(server)return true;if(certificate.empty()||privateKey.empty())return false;
  httpd_ssl_config_t config=HTTPD_SSL_CONFIG_DEFAULT();
  config.session_tickets=false; // CVE-2026-50586 workaround.
#if ESP_IDF_VERSION_MAJOR >= 5
  config.servercert=certificate.data();config.servercert_len=certificate.size();
#else
  config.cacert_pem=certificate.data();config.cacert_len=certificate.size();
#endif
  config.prvtkey_pem=privateKey.data();config.prvtkey_len=privateKey.size();
  config.httpd.max_open_sockets=2;config.httpd.max_uri_handlers=4;config.httpd.max_resp_headers=12;config.httpd.recv_wait_timeout=2;config.httpd.send_wait_timeout=2;config.httpd.lru_purge_enable=true;config.httpd.uri_match_fn=httpd_uri_match_wildcard;
  if(httpd_ssl_start(&server,&config)!=ESP_OK){server=nullptr;return false;}
  httpd_uri_t get{};get.uri="/*";get.method=HTTP_GET;get.handler=enqueue;httpd_uri_t post=get;post.method=HTTP_POST;
  if(httpd_register_uri_handler(server,&get)!=ESP_OK||httpd_register_uri_handler(server,&post)!=ESP_OK){httpd_ssl_stop(server);server=nullptr;return false;}
  portENTER_CRITICAL(&mux);accepting=true;portEXIT_CRITICAL(&mux);return true;
}
void stop(){
  portENTER_CRITICAL(&mux);accepting=false;Job* j=pending;pending=nullptr;portEXIT_CRITICAL(&mux);
  if(j){j->result=ESP_FAIL;xSemaphoreGive(j->done);}if(server){httpd_ssl_stop(server);server=nullptr;}
}
void tick(){
  if(exporting.ticket.length()&&(App::now()>=exporting.until||!App::authorized(exporting.owner)))clearExport();
  portENTER_CRITICAL(&mux);Job* job=pending;pending=nullptr;portEXIT_CRITICAL(&mux);if(!job)return;
  job->result=dispatch(job->request,job->publicInput);
  xSemaphoreGive(job->done);
}
}
