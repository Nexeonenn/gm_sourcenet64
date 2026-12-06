#include <tier0/dbg.h>
#include <tier0/logging.h>

// Garry's Mod's server-side tier0_srv does not export the newer Source SDK
// logging API used by sourcesdk-minimal's Tier1 objects. These SDK logging
// hooks are diagnostic-only for SourceNet; keep them local to this module
// rather than requiring symbols that the host does not provide.

LoggingChannelID_t LOG_GENERAL = 0;

bool LoggingSystem_IsChannelEnabled( LoggingChannelID_t, LoggingSeverity_t )
{
	return false;
}

LoggingResponse_t LoggingSystem_Log(
	LoggingChannelID_t,
	LoggingSeverity_t,
	const char *,
	...
)
{
	return LR_CONTINUE;
}


// GMod's x86-64 tier0_srv exports the same method with uint64_t as the
// thread-id parameter (Itanium ABI: "y"), while sourcesdk-minimal was built
// against uint32_t ("j"). Keep the caller-facing symbol expected by the SDK
// and forward to the host implementation after zero-extending the thread ID.
#if defined(__x86_64__)
extern "C" void SourceNet_CThreadFastMutexLock_Host(
	void *self,
	unsigned long threadId,
	unsigned int spinSleepTime
) __asm__("_ZNV16CThreadFastMutex4LockEyj");

extern "C" void SourceNet_CThreadFastMutexLock_Compat(
	void *self,
	unsigned int threadId,
	unsigned int spinSleepTime
) __asm__("_ZNV16CThreadFastMutex4LockEjj");

extern "C" void SourceNet_CThreadFastMutexLock_Compat(
	void *self,
	unsigned int threadId,
	unsigned int spinSleepTime
)
{
	SourceNet_CThreadFastMutexLock_Host(
		self,
		static_cast<unsigned long>( threadId ),
		spinSleepTime
	);
}
#endif
