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


// GMod's x86-64 tier0_srv may expose CThreadFastMutex::Lock with a
// 64-bit ThreadId_t, while sourcesdk-minimal's Tier1 objects reference the
// uint32_t variant. Resolve the host implementation at runtime: directly
// linking the alternate mangled symbol makes the LTO link fail because the
// SDK's generic libtier0 link target does not provide the host-only export.
#if defined(__x86_64__)
#include <cstdlib>
#include <dlfcn.h>

using SourceNet_CThreadFastMutexLock_Host_t =
	void ( * )( void *, unsigned long long, unsigned int );

static SourceNet_CThreadFastMutexLock_Host_t SourceNet_GetHostMutexLock( )
{
	static SourceNet_CThreadFastMutexLock_Host_t hostLock = [] ( )
	{
		void *symbol = dlsym( RTLD_DEFAULT, "_ZNV16CThreadFastMutex4LockEyj" );
		if( symbol == nullptr )
			symbol = dlsym( RTLD_DEFAULT, "_ZNV16CThreadFastMutex4LockEmj" );

		return reinterpret_cast<SourceNet_CThreadFastMutexLock_Host_t>( symbol );
	}( );

	return hostLock;
}

extern "C" void SourceNet_CThreadFastMutexLock_Compat(
	void *self,
	unsigned int threadId,
	unsigned int spinSleepTime
) __asm__( "_ZNV16CThreadFastMutex4LockEjj" );

extern "C" void SourceNet_CThreadFastMutexLock_Compat(
	void *self,
	unsigned int threadId,
	unsigned int spinSleepTime
)
{
	SourceNet_CThreadFastMutexLock_Host_t hostLock = SourceNet_GetHostMutexLock( );
	if( hostLock == nullptr )
		std::abort( );

	hostLock( self, static_cast<unsigned long long>( threadId ), spinSleepTime );
}
#endif
