#include "gametags.hpp"

#include <GarrysMod/FunctionPointers.hpp>
#include <GarrysMod/InterfacePointers.hpp>

#include <detouring/classproxy.hpp>

#include <strtools.h>
#include <networkstringtabledefs.h>
#include <steam/steam_gameserver.h>

class CBaseServer;
class CSteam3Server : public CSteamGameServerAPIContext { };

namespace GameTags
{
	class CBaseServerProxy : Detouring::ClassProxy<CBaseServer, CBaseServerProxy>
	{
	public:
		static void Initialize( GarrysMod::Lua::ILuaBase *LUA )
		{
			RecalculateTags_original = FunctionPointers::CBaseServer_RecalculateTags( );
			if( RecalculateTags_original == nullptr )
			{
#if defined( __linux__ ) && defined( __x86_64__ )
				// The current Linux x86-64 GMod server does not expose this symbol,
				// and garrysmod_common has no x86-64 signature for it. GameTags is
				// optional, so keep the rest of SourceNet loadable on this platform.
				return;
#else
				LUA->ThrowError( "unable to find CBaseServer::RecalculateTags" );
#endif
			}

			FunctionPointers::Steam3Server_t Steam3Server = FunctionPointers::Steam3Server( );
			if( Steam3Server == nullptr )
				LUA->ThrowError( "unable to find Steam3Server" );

			gameserver_context = Steam3Server( );
			if( gameserver_context == nullptr )
				LUA->ThrowError( "unable to load CSteamGameServerAPIContext interface" );
		}

		void RecalculateTags( )
		{
			ISteamGameServer *gameserver = gameserver_context->SteamGameServer( );
			if( gameserver != nullptr )
				gameserver->SetGameTags( gametags_substitute.c_str( ) );
		}

		static bool HookRecalculateTags( )
		{
			return Hook( RecalculateTags_original, &CBaseServerProxy::RecalculateTags );
		}

		static bool UnHookRecalculateTags( )
		{
			if( RecalculateTags_original == nullptr )
				return false;

			return UnHook( RecalculateTags_original );
		}

		LUA_FUNCTION_STATIC_MEMBER( SetGameTags )
		{
			if( RecalculateTags_original == nullptr )
			{
				LUA->PushBool( false );
				return 1;
			}

			if( LUA->IsType( 1, GarrysMod::Lua::Type::STRING ) )
				gametags_substitute = LUA->GetString( 1 );
			else
				gametags_substitute.clear( );

			LUA->PushBool(
				!gametags_substitute.empty( ) ?
				HookRecalculateTags( ) :
				UnHookRecalculateTags( )
			);
			return 1;
		}

	private:
		static FunctionPointers::CBaseServer_RecalculateTags_t RecalculateTags_original;
		static CSteam3Server *gameserver_context;
		static std::string gametags_substitute;
	};

	FunctionPointers::CBaseServer_RecalculateTags_t
		CBaseServerProxy::RecalculateTags_original = nullptr;
	CSteam3Server *CBaseServerProxy::gameserver_context = nullptr;
	std::string CBaseServerProxy::gametags_substitute;

	void PreInitialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		CBaseServerProxy::Initialize( LUA );
	}

	void Initialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		LUA->PushCFunction( CBaseServerProxy::SetGameTags );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SetGameTags" );
	}

	void Deinitialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		CBaseServerProxy::UnHookRecalculateTags( );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SetGameTags" );
	}
}
