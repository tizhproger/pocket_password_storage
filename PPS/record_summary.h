#pragma once
#include "storage.h"

// Only values explicitly encoded as tag metadata may appear in a list response.
inline bool appendRecordSummary(JsonObject out,JsonObjectConst entry){
  out["id"]=entry["id"];out["site"]=entry["site"];out["login"]=entry["login"];
  out["has_password"]=entry["password"].as<JsonString>().size()>0;
  auto fields=out["fields"].to<JsonArray>();
  auto tags=out["tags"].to<JsonArray>();
  for(auto x:entry["extras"].as<JsonArrayConst>()){
    const char* name=x["name"].as<const char*>();
    if(!strcmp(name,"__pps_tags_v1")){
      auto value=x["value"].as<JsonString>();SecureJson parsed(2048);
      PpsMemory::Attempt attempt;
      if(deserializeChecked(parsed,reinterpret_cast<const uint8_t*>(value.c_str()),value.size())&&parsed.is<JsonArray>()&&parsed.size()<=8){
        bool valid=true;
        for(auto tag:parsed.as<JsonArrayConst>()){
          if(!tag.is<const char*>()){valid=false;break;}
          auto s=tag.as<JsonString>();
          if(!s.size()||s.size()>32||strpbrk(s.c_str(),",\r\n")){valid=false;break;}
        }
        if(valid){for(auto tag:parsed.as<JsonArrayConst>())if(!tags.add(tag))return false;continue;}
      }
      if(attempt.failed())return false;
    }
    auto field=fields.add<JsonObject>();
    field["name"]=x["name"];field["present"]=x["value"].as<JsonString>().size()>0;
  }
  return !out.isNull();
}
