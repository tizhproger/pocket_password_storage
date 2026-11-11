#ifndef PPS_PROJECT_STORAGE_H_INCLUDED
#define PPS_PROJECT_STORAGE_H_INCLUDED

#include "config.h"
#include "secure.h"
#include "outcome.h"
namespace Vault {
enum class State {Empty,Legacy,Locked,Unlocked,Corrupt,FsError};
bool begin();
size_t recordCount();
size_t recordBytes();
Outcome rowsFrom(size_t offset,size_t limit,Outcome(*visit)(void*,size_t,const uint8_t*,size_t),void*);
Outcome rowAt(size_t position,SecureJson& out);
Outcome listRows(size_t offset,size_t limit,SecureJson& out);
Outcome mutate(const char* action,size_t position,const char* expectedId,SecureJson& input);
Outcome startImport(const String& owner,size_t count,const char* digest,SecureJson& reply);
Outcome importChunk(const String& owner,const char* ticket,size_t offset,JsonString wire,bool legacy);
Outcome finishImport(const String& owner,const char* ticket);
State state();
Outcome lastResult();
uint32_t readLastMillis();
uint32_t readPeakMillis();
size_t readJsonAllocatedBytes();
size_t saveJsonAllocatedBytes();
size_t saveSerializedBytes();
const char* savePhase();
const char* stateName();
void lock();
bool unlock(const String&,bool byPin=false);
bool initialize(const String&,const String&,bool migrate,const String& legacyPassword);
Outcome verifyMaster(const String&);
bool read(SecureJson&);
Outcome changeMaster(const String&,const String&);
Outcome checkpointImport();
Outcome restorePrevious(const String& currentMaster,bool beforeImport=false);
bool changePin(const String&);
bool recoverPrevious(const String&);
bool reset(bool allowFormat);
bool finishLegacyCleanup();
String revision();
bool validPin(const String&);
bool validMaster(const String&);
bool validate(JsonVariantConst);
bool importEntries(JsonVariantConst,SecureJson&,bool legacy);
}

#endif
