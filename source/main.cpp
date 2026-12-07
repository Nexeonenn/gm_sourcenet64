#include "main.hpp"
#include "net.hpp"
#include "hooks.hpp"
#include "sn_bf_write.hpp"
#include "sn_bf_read.hpp"
#include "netchannel.hpp"
#include "netchannelhandler.hpp"
#include "subchannel.hpp"
#include "datafragments.hpp"
#include "filehandle.hpp"
#include "ucharptr.hpp"
#include "netadr.hpp"
#include "networkstringtablecontainer.hpp"
#include "networkstringtable.hpp"
#include "gameeventmanager.hpp"
#include "gameevent.hpp"
#include "netmessage.hpp"

#if defined SOURCENET_SERVER

#include "server/datapack.hpp"
#include "server/gametags.hpp"

#endif

#include <GarrysMod/InterfacePointers.hpp>

#include <interface.h>
#include <eiface.h>
#include <cdll_int.h>
#include <iserver.h>

#include <cstdio>
#include <cstring>

namespace global
{
	static bool loaded = false;

	const char *tostring_format = "%s: %p";

	GarrysMod::Lua::ILuaBase *lua = nullptr;

	const SourceSDK::FactoryLoader engine_loader( "engine" );
	const SourceSDK::ModuleLoader client_loader( "client" );
	const SourceSDK::ModuleLoader server_loader( "server" );

	IVEngineServer *engine_server = nullptr;
	IVEngineClient *engine_client = nullptr;
	IServer *server = nullptr;

	bool is_dedicated = true;

	LUA_FUNCTION( index )
	{
		LUA->GetMetaTable( 1 );
		LUA->Push( 2 );
		LUA->RawGet( -2 );
		if( !LUA->IsType( -1, GarrysMod::Lua::Type::NIL ) )
			return 1;

		LUA->GetFEnv( 1 );
		LUA->Push( 2 );
		LUA->RawGet( -2 );
		return 1;
	}

	LUA_FUNCTION( newindex )
	{
		LUA->GetFEnv( 1 );
		LUA->Push( 2 );
		LUA->Push( 3 );
		LUA->RawSet( -3 );
		return 0;
	}

	LUA_FUNCTION( GetTable )
	{
		LUA->GetFEnv( 1 );
		return 1;
	}

	void CheckType( GarrysMod::Lua::ILuaBase *LUA, int32_t index, int32_t type, const char *nametype )
	{
		if( !LUA->IsType( index, type ) )
			LUA->TypeError( index, nametype );
	}

	static void Initialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		LUA->CreateTable( );

		LUA->PushString( "sourcenet 1.1.17" );
		LUA->SetField( -2, "Version" );

		// version num follows LuaJIT style, xxyyzz
		LUA->PushNumber( 10117 );
		LUA->SetField( -2, "VersionNum" );

		// Use the explicit global-table API instead of the pseudo-index.
		LUA->PushSpecial( GarrysMod::Lua::SPECIAL_GLOB );
		LUA->Push( -2 );
		LUA->SetField( -2, "sourcenet" );
		LUA->Pop( 2 );

		loaded = true;
	}

	static void Deinitialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "sourcenet" );

		loaded = false;
	}

}

// The Lua helpers used by this module (GetFEnv/SetFEnv) operate on the
// lua_State stored inside ILuaBase. The regular Lua callback wrappers call
// SetState(), but the stock module entry-point wrappers do not. Initialize
// that state before running module initialization or teardown.
#undef GMOD_MODULE_OPEN
#define GMOD_MODULE_OPEN( ) \
	int gmod13_open__Imp( GarrysMod::Lua::ILuaBase *LUA ); \
	GMOD_DLL_EXPORT int gmod13_open( lua_State *L ) \
	{ \
		if( L == nullptr || L->luabase == nullptr ) \
			return 1; \
		L->luabase->SetState( L ); \
		return gmod13_open__Imp( L->luabase ); \
	} \
	int gmod13_open__Imp( [[maybe_unused]] GarrysMod::Lua::ILuaBase *LUA )

#undef GMOD_MODULE_CLOSE
#define GMOD_MODULE_CLOSE( ) \
	int gmod13_close__Imp( GarrysMod::Lua::ILuaBase *LUA ); \
	GMOD_DLL_EXPORT int gmod13_close( lua_State *L ) \
	{ \
		if( L == nullptr || L->luabase == nullptr ) \
			return 1; \
		L->luabase->SetState( L ); \
		return gmod13_close__Imp( L->luabase ); \
	} \
	int gmod13_close__Imp( [[maybe_unused]] GarrysMod::Lua::ILuaBase *LUA )

GMOD_MODULE_OPEN( )
{
	global::lua = LUA;

	global::engine_server = InterfacePointers::VEngineServer( );
	if( global::engine_server == nullptr )
		LUA->ThrowError( "failed to retrieve server engine interface" );

	global::is_dedicated = global::engine_server->IsDedicatedServer( );
	if( !global::is_dedicated )
	{
		global::engine_client = InterfacePointers::VEngineClient( );
		if( global::engine_client == nullptr )
			LUA->ThrowError( "failed to retrieve client engine interface" );
	}

	#if defined( __linux__ ) && defined( __x86_64__ )
	// VEngineServer021 does not expose GetIServer() on the Linux x86-64
	// dedicated server. Resolve the native IServer instance from the
	// CreateFakeClient implementation without invoking that method.
	{
		struct MemberPointerRepresentation
		{
			intptr_t pointer;
			intptr_t adjustment;
		};

		auto create_fake_client = &IVEngineServer::CreateFakeClient;
		MemberPointerRepresentation representation = {};
		static_assert( sizeof( create_fake_client ) == sizeof( representation ),
			"Unexpected Itanium member-function pointer representation" );
		std::memcpy( &representation, &create_fake_client, sizeof( representation ) );

		if( representation.pointer > 0 && ( representation.pointer & 1 ) != 0 )
		{
			const size_t vtable_index = static_cast<size_t>( ( representation.pointer - 1 ) / sizeof( void * ) );
			void **vtable = *reinterpret_cast<void ***>( global::engine_server );
			void *function = vtable[ vtable_index ];
			const unsigned char *code = static_cast<const unsigned char *>( function );

			// The current implementation starts with LEA RDI, [RIP+disp32].
			if( code != nullptr && code[ 0 ] == 0x48 && code[ 1 ] == 0x8D && code[ 2 ] == 0x3D )
			{
				int32_t displacement = 0;
				std::memcpy( &displacement, code + 3, sizeof( displacement ) );
				unsigned char *object = const_cast<unsigned char *>( code + 7 + displacement );
				void **server_vtable = *reinterpret_cast<void ***>( object );

				// CreateFakeClient uses this object as the native IServer.
				if( server_vtable != nullptr &&
					server_vtable[ 0 ] != nullptr &&
					server_vtable[ 0x198 / sizeof( void * ) ] != nullptr )
					global::server = reinterpret_cast<IServer *>( object );
			}
		}
	}
#endif

if( global::server == nullptr )
	global::server = InterfacePointers::Server( );
	if( global::server == nullptr )
		LUA->ThrowError( "failed to locate IServer" );

#if defined SOURCENET_SERVER

	DataPack::PreInitialize( LUA );
	GameTags::PreInitialize( LUA );

#endif

	NetMessage::PreInitialize( LUA );
	Hooks::PreInitialize( LUA );

	sn_bf_write::Initialize( LUA );
	sn_bf_read::Initialize( LUA );
	NetChannel::Initialize( LUA );
	subchannel::Initialize( LUA );
	dataFragments::Initialize( LUA );
	FileHandle::Initialize( LUA );
	UCHARPTR::Initialize( LUA );
	netadr::Initialize( LUA );
	NetChannelHandler::Initialize( LUA );
	NetworkStringTableContainer::Initialize( LUA );
	NetworkStringTable::Initialize( LUA );
	GameEventManager::Initialize( LUA );
	GameEvent::Initialize( LUA );

#if defined SOURCENET_SERVER

	DataPack::Initialize( LUA );
	GameTags::Initialize( LUA );

#endif

	NetMessage::Initialize( LUA );
	Hooks::Initialize( LUA );
	global::Initialize( LUA );

	// Re-assert the constructor after all other module initializers have run.
	NetChannel::RegisterGlobal( LUA );

	return 0;
}

GMOD_MODULE_CLOSE( )
{
	if( !global::loaded )
		return 0;

	sn_bf_write::Deinitialize( LUA );
	sn_bf_read::Deinitialize( LUA );
	NetChannel::Deinitialize( LUA );
	subchannel::Deinitialize( LUA );
	dataFragments::Deinitialize( LUA );
	FileHandle::Deinitialize( LUA );
	UCHARPTR::Deinitialize( LUA );
	netadr::Deinitialize( LUA );
	NetChannelHandler::Deinitialize( LUA );
	NetworkStringTableContainer::Deinitialize( LUA );
	NetworkStringTable::Deinitialize( LUA );
	GameEventManager::Deinitialize( LUA );
	GameEvent::Deinitialize( LUA );

#if defined SOURCENET_SERVER

	DataPack::Deinitialize( LUA );
	GameTags::Deinitialize( LUA );

#endif

	NetMessage::Deinitialize( LUA );
	Hooks::Deinitialize( LUA );
	global::Deinitialize( LUA );

	return 0;
}
