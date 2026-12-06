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
