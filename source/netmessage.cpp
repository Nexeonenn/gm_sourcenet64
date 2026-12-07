#include "netmessage.hpp"
#include "netmessages.hpp"
#include "sn_bf_write.hpp"
#include "sn_bf_read.hpp"
#include "netchannel.hpp"
#include "net.hpp"

#include <GarrysMod/FunctionPointers.hpp>
#include <Platform.hpp>

#include <detouring/helpers.hpp>
#include <detouring/hde.h>

#include <inetmessage.h>

#if defined( SYSTEM_LINUX ) && defined( ARCHITECTURE_X86_64 )
#include <GarrysMod/FactoryLoader.hpp>
#include <scanning/symbolfinder.hpp>
#endif

#include <unordered_map>
#include <unordered_set>

#if defined( SYSTEM_LINUX ) && defined( ARCHITECTURE_X86_64 )
#include <link.h>
#endif

#if defined( ARCHITECTURE_X86 )

typedef hde32s hdes;

inline uint32_t hde_disasm( const void *code, hde32s &hs )
{
	return hde32_disasm( code, &hs );
}

inline uint32_t hde_getimm( const hde32s &hs )
{
	return hs.imm.imm32;
}

#elif defined( ARCHITECTURE_X86_64 )

typedef hde64s hdes;

inline uint32_t hde_disasm( const void *code, hde64s &hs )
{
	return hde64_disasm( code, &hs );
}

inline uint64_t hde_getimm( const hde64s &hs )
{
	return hs.imm.imm64;
}

#else

#error Unknown architecture!

#endif

#if defined( SYSTEM_LINUX ) && defined( ARCHITECTURE_X86_64 )
static const void *ResolveLinuxX64EngineFunction(
	const char *signature, size_t length, const void *starting_point = nullptr
)
{
	static SourceSDK::FactoryLoader engine_loader( "engine" );
	static SymbolFinder symbol_finder;
	return symbol_finder.Resolve( engine_loader.GetModule( ), signature, length, starting_point );
}
#endif

namespace NetMessage
{
	using namespace NetMessages;

	struct Container
	{
		INetMessage *msg;
		CNetChan *netchan;
	};

	static int32_t metatype = 0;
	static const char *metaname = "INetMessage";
	static const char *table_name = "sourcenet_INetMessage";

	static std::unordered_map<std::string, void( *)( GarrysMod::Lua::ILuaBase * )> netmessages_setup;
	static std::unordered_map<std::string, void **> netmessages_vtables;
	// Track only messages that SourceNet has exposed to Lua. Do not walk
	// CNetChan::m_NetMessages during shutdown: the engine may already be
	// tearing down that CUtlVector while CBaseClient::Disconnect is running.
	static std::unordered_map<CNetChan *, std::unordered_set<INetMessage *>> netmessages_by_channel;

	static bool IsValid( INetMessage *msg, CNetChan *netchan )
	{
		return msg != nullptr && NetChannel::IsValid( netchan );
	}

	void Push( GarrysMod::Lua::ILuaBase *LUA, INetMessage *msg, CNetChan *netchan )
	{
		if( msg == nullptr )
		{
			LUA->PushNil( );
			return;
		}

		LUA->GetField( GarrysMod::Lua::INDEX_REGISTRY, table_name );
		LUA->PushUserdata( msg );
		LUA->GetTable( -2 );
		if( LUA->IsType( -1, metatype ) )
		{
			LUA->Remove( -2 );
			return;
		}

		LUA->Pop( 1 );

		Container *udata = LUA->NewUserType<Container>( metatype );
		udata->msg = msg;
		udata->netchan = netchan;

		LUA->PushMetaTable( metatype );
		LUA->SetMetaTable( -2 );

		LUA->CreateTable( );

		auto it = netmessages_setup.find( msg->GetName( ) );
		if( it != netmessages_setup.end( ) )
			( *it ).second( LUA );

		LUA->SetFEnv( -2 );

		if( netchan != nullptr )
		{
			LUA->PushUserdata( netchan );
			LUA->Push( -2 );
			LUA->SetTable( -4 );
			LUA->Remove( -2 );

			netmessages_by_channel[netchan].insert( msg );
		}
	}

	inline Container *GetUserData( GarrysMod::Lua::ILuaBase *LUA, int32_t index )
	{
		global::CheckType( LUA, index, metatype, metaname );
		return LUA->GetUserType<Container>( index, metatype );
	}

	INetMessage *Get( GarrysMod::Lua::ILuaBase *LUA, int32_t index, CNetChan **netchan )
	{
		Container *udata = GetUserData( LUA, index );
		INetMessage *msg = udata->msg;
		CNetChan *netchannel = udata->netchan;
		if( !IsValid( msg, netchannel ) )
			LUA->FormattedError( "invalid %s", metaname );

		if( netchan != nullptr )
			*netchan = netchannel;

		return msg;
	}

	void Destroy( GarrysMod::Lua::ILuaBase *LUA, CNetChan *netchan )
	{
		if( netchan == nullptr )
			return;

		auto it = netmessages_by_channel.find( netchan );
		if( it == netmessages_by_channel.end( ) )
			return;

		LUA->GetField( GarrysMod::Lua::INDEX_REGISTRY, table_name );

		for( INetMessage *msg : it->second )
		{
			LUA->PushUserdata( msg );
			LUA->PushNil( );
			LUA->SetTable( -3 );
		}

		LUA->Pop( 1 );
		netmessages_by_channel.erase( it );
	}

	LUA_FUNCTION_STATIC( gc )
	{
		Container *udata = GetUserData( LUA, 1 );
		if( udata->netchan == nullptr )
			delete udata->msg;

		LUA->SetUserType( 1, nullptr );

		return 0;
	}

	LUA_FUNCTION_STATIC( eq )
	{
		LUA->PushBool( Get( LUA, 1 ) == Get( LUA, 2 ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( tostring )
	{
		LUA->PushString( Get( LUA, 1 )->ToString( ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( GetType )
	{
		LUA->PushNumber( Get( LUA, 1 )->GetType( ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( GetGroup )
	{
		LUA->PushNumber( Get( LUA, 1 )->GetGroup( ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( GetName )
	{
		LUA->PushString( Get( LUA, 1 )->GetName( ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( GetNetChannel )
	{
		NetChannel::Push( LUA, static_cast<CNetChan *>( Get( LUA, 1 )->GetNetChannel( ) ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( SetNetChannel )
	{
		Get( LUA, 1 )->SetNetChannel( NetChannel::Get( LUA, 2 ) );
		return 0;
	}

	LUA_FUNCTION_STATIC( IsReliable )
	{
		LUA->PushBool( Get( LUA, 1 )->IsReliable( ) );
		return 1;
	}

	LUA_FUNCTION_STATIC( SetReliable )
	{
		INetMessage *msg = Get( LUA, 1 );
		LUA->CheckType( 2, GarrysMod::Lua::Type::BOOL );

		msg->SetReliable( LUA->GetBool( 2 ) );

		return 0;
	}

	LUA_FUNCTION_STATIC( ReadFromBuffer )
	{
		INetMessage *msg = Get( LUA, 1 );
		bf_read *reader = sn_bf_read::Get( LUA, 2 );

		LUA->PushBool( msg->ReadFromBuffer( *reader ) );

		return 1;
	}

	LUA_FUNCTION_STATIC( WriteToBuffer )
	{
		INetMessage *msg = Get( LUA, 1 );
		bf_write *writer = sn_bf_write::Get( LUA, 2 );

		LUA->PushBool( msg->WriteToBuffer( *writer ) );

		return 1;
	}

	LUA_FUNCTION_STATIC( Process )
	{
		LUA->PushBool( Get( LUA, 1 )->Process( ) );
		return 1;
	}

	inline void BuildVTable( void **source, void **destination )
	{

#if defined SYSTEM_WINDOWS

		static const size_t offset = 0;

#elif defined SYSTEM_POSIX

		static const size_t offset = 1;

#endif

		uintptr_t *src = reinterpret_cast<uintptr_t *>( source ),
			*dst = reinterpret_cast<uintptr_t *>( destination );

		Detouring::ProtectMemory( dst, ( 12 + offset ) * sizeof( uintptr_t ), false );

		dst[3 + offset] = src[3 + offset]; // Process

		dst[4 + offset] = src[4 + offset]; // ReadFromBuffer
		dst[5 + offset] = src[5 + offset]; // WriteToBuffer

		dst[7 + offset] = src[7 + offset]; // GetType
		dst[8 + offset] = src[8 + offset]; // GetGroup
		dst[9 + offset] = src[9 + offset]; // GetName

		dst[11 + offset] = src[11 + offset]; // ToString

		Detouring::ProtectMemory( dst, ( 12 + offset ) * sizeof( uintptr_t ), true );
	}

	inline bool IsEndOfFunction( const hdes &instruction )
	{
		return instruction.opcode == 0xC3

#if defined SYSTEM_WINDOWS

			|| instruction.opcode == 0xC2

#if defined ARCHITECTURE_X86_64

			|| ( instruction.len == 7 && instruction.opcode == 0xFF )

#endif

#elif defined SYSTEM_LINUX

			|| instruction.opcode == 0x5D

#endif

			;
	}

#if defined SYSTEM_WINDOWS

	inline bool IsPossibleVTable( const hdes &instruction, const uintptr_t funcCode, void ***vtable )
	{

#if defined ARCHITECTURE_X86_64

		if( instruction.len == 7 &&
			instruction.opcode == 0x8D &&
			( instruction.flags & F_DISP32 ) != 0 &&
			instruction.disp.disp32 >= 10000 )
		{
			*vtable = reinterpret_cast<void **>( funcCode + instruction.len + instruction.disp.disp32 );
			return true;
		}

#endif

		if( instruction.len == 6 &&
			instruction.opcode == 0xC7 &&
			( instruction.flags & F_IMM32 ) != 0 &&
			instruction.imm.imm32 >= 10000 )
		{
			*vtable = reinterpret_cast<void **>( hde_getimm( instruction ) );
			return true;
		}

		return false;
	}

#elif defined SYSTEM_LINUX

#if defined ARCHITECTURE_X86_64
	struct MemorySegmentCheck
	{
		uintptr_t address;
		size_t length;
		uint32_t required_flags;
		bool found;
	};

	static int CheckMemorySegment( dl_phdr_info *info, size_t, void *opaque )
	{
		MemorySegmentCheck *check = static_cast<MemorySegmentCheck *>( opaque );

		for( ElfW(Word) i = 0; i < info->dlpi_phnum; ++i )
		{
			const ElfW(Phdr) &header = info->dlpi_phdr[i];
			if( header.p_type != PT_LOAD || ( header.p_flags & check->required_flags ) != check->required_flags )
				continue;

			const uintptr_t start = static_cast<uintptr_t>( info->dlpi_addr ) + header.p_vaddr;
			const uintptr_t end = start + header.p_memsz;
			if( check->address >= start && check->address <= end &&
				check->length <= end - check->address )
			{
				check->found = true;
				return 1;
			}
		}

		return 0;
	}

	static bool IsInMemorySegment( const void *address, size_t length, uint32_t required_flags )
	{
		if( address == nullptr || length == 0 )
			return false;

		MemorySegmentCheck check = {
			reinterpret_cast<uintptr_t>( address ), length, required_flags, false
		};
		dl_iterate_phdr( CheckMemorySegment, &check );
		return check.found;
	}

	static bool IsValidNetMessageVTable( void **vtable )
	{
		// Linux INetMessage uses the Itanium ABI vtable layout. BuildVTable
		// later copies these seven virtual methods (including GetName at slot
		// 10). A LEA from ConnectionStart can also reference string literals;
		// do not mistake those addresses for a vtable.
		static const size_t method_slots[] = { 4, 5, 6, 8, 9, 10, 12 };

		if( !IsInMemorySegment( vtable - 2, 15 * sizeof( void * ), PF_R ) )
			return false;

		// Validate the Itanium RTTI header as well as the function slots.
		const void *type_info = vtable[-1];
		if( !IsInMemorySegment( type_info, 2 * sizeof( void * ), PF_R ) )
			return false;

		const char *type_name = reinterpret_cast<const char *const *>( type_info )[1];
		if( !IsInMemorySegment( type_name, 1, PF_R ) )
			return false;

		for( size_t slot : method_slots )
		{
			if( !IsInMemorySegment( vtable[slot], 1, PF_X ) )
				return false;
		}

		// GetName() in the current x86-64 engine is a leaf method returning
		// its message-name literal with LEA RAX,[RIP+disp32]; RET. Reject
		// unrelated executable vtables whose slot happens to be executable
		// but returns an integer (which later reaches strlen()).
		const uint8_t *get_name = reinterpret_cast<const uint8_t *>( vtable[10] );
		if( !IsInMemorySegment( get_name, 8, PF_X ) ||
			get_name[0] != 0x48 || get_name[1] != 0x8D || get_name[2] != 0x05 ||
			get_name[7] != 0xC3 )
			return false;

		return true;
	}
#endif

	inline bool IsPossibleVTable( const hdes &instruction, const uintptr_t funcCode, void ***vtable )
	{

#if defined ARCHITECTURE_X86_64

		if( instruction.len == 7 &&
			instruction.opcode == 0x8B &&
			instruction.flags & F_DISP32 &&
			instruction.disp.disp32 >= 10000 )
		{
			const uintptr_t address = *reinterpret_cast<const uintptr_t *>( funcCode + instruction.len + instruction.disp.disp32 );
			void **candidate = reinterpret_cast<void **>( address + 16 );
			if( !IsValidNetMessageVTable( candidate ) )
				return false;

			*vtable = candidate;
			return true;
		}

		if( instruction.len == 7 &&
			instruction.opcode == 0x8D &&
			( instruction.flags & F_DISP32 ) != 0 &&
			instruction.disp.disp32 >= 10000 )
		{
			void **candidate = reinterpret_cast<void **>( funcCode + instruction.len + instruction.disp.disp32 );
			if( !IsValidNetMessageVTable( candidate ) )
				return false;

			*vtable = candidate;
			return true;
		}

#elif defined ARCHITECTURE_X86

		if( instruction.opcode == 0xC7 &&
			( instruction.flags & F_IMM32 ) != 0 &&
			instruction.imm.imm32 >= 10000 && instruction.imm.imm32 != 0xFFFFFFFF &&
			( instruction.len == 6 || instruction.len == 7 ) )
		{
			*vtable = reinterpret_cast<void **>( hde_getimm( instruction ) );
			return true;
		}

#endif

		return false;
	}

#elif defined SYSTEM_MACOSX

	inline bool IsPossibleVTable( const hdes &instruction, const uintptr_t, void ***vtable )
	{
		if( instruction.len == 6 &&
			instruction.opcode == 0x8B &&
			( instruction.flags & F_IMM32 ) != 0 &&
			instruction.imm.imm32 >= 10000 )
		{
			*vtable = reinterpret_cast<void **>( hde_getimm( instruction ) );
			return true;
		}

		return false;
	}

#endif

	inline const void *AdvancePointer( const void *pointer, uint32_t offset )
	{
		return reinterpret_cast<const void *>( reinterpret_cast<uintptr_t>( pointer ) + offset );
	}

	static void ResolveMessagesFromFunctionCode( GarrysMod::Lua::ILuaBase *LUA, const void *funcCode )
	{
		CNetMessage *msg = new( std::nothrow ) CNetMessage;
		if( msg == nullptr )
			LUA->FormattedError( "failed to create CNetMessage object for netmessages resolution" );

		void **msgvtable = msg->GetVTable( );

		hdes hs;
		for(
			uint32_t len = hde_disasm( funcCode, hs );
			!IsEndOfFunction( hs );
			funcCode = AdvancePointer( funcCode, len ), len = hde_disasm( funcCode, hs )
		)
		{
			void **vtable = nullptr;
			if( IsPossibleVTable( hs, reinterpret_cast<uintptr_t>( funcCode ), &vtable ) )
			{
				msg->InstallVTable( vtable );

				const char *name = msg->GetName( );
				if( netmessages_vtables.find( name ) == netmessages_vtables.end( ) )
					netmessages_vtables[name] = vtable;
			}
		}

		msg->InstallVTable( msgvtable );
		delete msg;
	}

	void PreInitialize( GarrysMod::Lua::ILuaBase *LUA )
	{
#if defined( SYSTEM_LINUX ) && defined( ARCHITECTURE_X86_64 )
		// Linux x86-64 GMod ships a stripped engine_srv.so, so the common
		// mangled-name lookup cannot find these methods. Resolve each method
		// independently with a native x86-64 signature. Both signatures were
		// checked against the engine binary and match exactly once.
		static const char CBaseClient_ConnectionStartSignature[] =
			"\x55\x48\x8D\x15\x2A\x2A\x2A\x2A\x48\x89\xE5\x53\x48\x89\xFB"
			"\x48\x83\xEC\x38\x48\x8B\x07\x48\x8B\x80\xE0\x00\x00\x00"
			"\x48\x39\xD0\x75\x66\x0F\xB6\x97\xCC\x05\x00\x00";
		static const char CBaseClientState_ConnectionStartSignature[] =
			"\x55\x48\x89\xE5\x41\x56\x41\x55\x41\x54\x49\x89\xFC"
			"\xBF\x30\x00\x00\x00\x53\x48\x89\xF3\x49\x83\xC4\x10"
			"\xE8\x2A\x2A\x2A\x2A\x48\x89\xDF\x48\x89\xC6";

		const void *CBaseClient_ConnectionStart = ResolveLinuxX64EngineFunction(
			CBaseClient_ConnectionStartSignature, sizeof( CBaseClient_ConnectionStartSignature ) - 1
		);
		if( CBaseClient_ConnectionStart == nullptr )
			LUA->ThrowError( "failed to locate CBaseClient::ConnectionStart (Linux x86-64)" );

		const void *CBaseClientState_ConnectionStart = ResolveLinuxX64EngineFunction(
			CBaseClientState_ConnectionStartSignature, sizeof( CBaseClientState_ConnectionStartSignature ) - 1
		);
		if( CBaseClientState_ConnectionStart == nullptr )
			LUA->ThrowError( "failed to locate CBaseClientState::ConnectionStart (Linux x86-64)" );
#else
		const void *CBaseClient_ConnectionStart =
			reinterpret_cast<const void *>( FunctionPointers::CBaseClient_ConnectionStart( ) );
		if( CBaseClient_ConnectionStart == nullptr )
			LUA->ThrowError( "failed to locate CBaseClient::ConnectionStart" );

		const void *CBaseClientState_ConnectionStart =
			reinterpret_cast<const void *>( FunctionPointers::CBaseClientState_ConnectionStart( ) );
		if( CBaseClientState_ConnectionStart == nullptr )
			LUA->ThrowError( "failed to locate CBaseClientState::ConnectionStart" );
#endif

#if defined( SYSTEM_LINUX ) && defined( ARCHITECTURE_X86_64 )
		// These two tiny constructors have identical instruction bodies in the
		// stripped x86-64 engine. The first occurrence is CLC_CmdKeyValues;
		// SVC_CmdKeyValues follows it in the same engine text section.
		static const char CmdKeyValuesConstructorSignature[] =
			"\x48\x8D\x05\x2A\x2A\x2A\x2A\xC6\x47\x08\x01"
			"\x48\xC7\x47\x10\x00\x00\x00\x00\x48\x89\x77\x18"
			"\x48\x89\x07\xC3";

		const void *CLC_CmdKeyValues_Constructor = ResolveLinuxX64EngineFunction(
			CmdKeyValuesConstructorSignature, sizeof( CmdKeyValuesConstructorSignature ) - 1
		);
		if( CLC_CmdKeyValues_Constructor == nullptr )
			LUA->ThrowError( "failed to locate CLC_CmdKeyValues::CLC_CmdKeyValues (Linux x86-64)" );

		const void *SVC_CmdKeyValues_Constructor = ResolveLinuxX64EngineFunction(
			CmdKeyValuesConstructorSignature, sizeof( CmdKeyValuesConstructorSignature ) - 1,
			reinterpret_cast<const uint8_t *>( CLC_CmdKeyValues_Constructor ) + 16
		);
		if( SVC_CmdKeyValues_Constructor == nullptr )
			LUA->ThrowError( "failed to locate SVC_CmdKeyValues::SVC_CmdKeyValues (Linux x86-64)" );
#else
		const void *CLC_CmdKeyValues_Constructor =
			reinterpret_cast<const void *>( FunctionPointers::CLC_CmdKeyValues_Constructor( ) );
		if( CLC_CmdKeyValues_Constructor == nullptr )
			LUA->ThrowError( "failed to locate CLC_CmdKeyValues::CLC_CmdKeyValues" );

		const void *SVC_CmdKeyValues_Constructor =
			reinterpret_cast<const void *>( FunctionPointers::SVC_CmdKeyValues_Constructor( ) );
		if( SVC_CmdKeyValues_Constructor == nullptr )
			LUA->ThrowError( "failed to locate SVC_CmdKeyValues::SVC_CmdKeyValues" );
#endif

#if !defined( SYSTEM_LINUX ) || !defined( ARCHITECTURE_X86_64 )
		const void *SVC_CreateStringTable_Constructor =
			reinterpret_cast<const void *>( FunctionPointers::SVC_CreateStringTable_Constructor( ) );
		if( SVC_CreateStringTable_Constructor == nullptr )
			LUA->ThrowError( "failed to locate SVC_CreateStringTable::SVC_CreateStringTable" );
#endif

		ResolveMessagesFromFunctionCode( LUA, CBaseClient_ConnectionStart );

		ResolveMessagesFromFunctionCode( LUA, CBaseClientState_ConnectionStart );

		ResolveMessagesFromFunctionCode( LUA, CLC_CmdKeyValues_Constructor );

		ResolveMessagesFromFunctionCode( LUA, SVC_CmdKeyValues_Constructor );

#if !defined( SYSTEM_LINUX ) || !defined( ARCHITECTURE_X86_64 )
		ResolveMessagesFromFunctionCode( LUA, SVC_CreateStringTable_Constructor );
#endif
	}

	template<class NetMessage> int Constructor( lua_State *L )
	{
		GarrysMod::Lua::ILuaBase *LUA = L->luabase;
		LUA->SetState( L );
		CNetChan *netchan = NetChannel::Get( LUA, 1 );
		NetMessage *msg = new( std::nothrow ) NetMessage;
		if( msg != nullptr )
			msg->SetNetChannel( netchan );

		Push( LUA, new( std::nothrow ) NetMessage, netchan );
		return 1;
	}

	template<class NetMessage> void Register( GarrysMod::Lua::ILuaBase *LUA )
	{
		auto vtable = netmessages_vtables.find( NetMessage::Name );
		if( vtable == netmessages_vtables.end( ) )
		{
			// Some engine builds no longer expose every message vtable through
			// the functions scanned in PreInitialize. Keep the module usable
			// and omit only the unavailable message wrapper.
			return;
		}

		NetMessage *msg = new( std::nothrow ) NetMessage;
		if( msg == nullptr )
			LUA->FormattedError( "failed to create object for '%s'", NetMessage::Name );

		BuildVTable( vtable->second, msg->GetVTable( ) );
		delete msg;

		LUA->PushCFunction( Constructor<NetMessage> );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, NetMessage::LuaName );

		netmessages_setup[NetMessage::Name] = NetMessage::SetupLua;
	}

	template<class NetMessage> void UnRegister( GarrysMod::Lua::ILuaBase *LUA )
	{
		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, NetMessage::Name );
	}

	void Initialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		LUA->CreateTable( );
		LUA->SetField( GarrysMod::Lua::INDEX_REGISTRY, table_name );

		metatype = LUA->CreateMetaTable( metaname );

		LUA->PushCFunction( gc );
		LUA->SetField( -2, "__gc" );

		LUA->PushCFunction( eq );
		LUA->SetField( -2, "__eq" );

		LUA->PushCFunction( tostring );
		LUA->SetField( -2, "__tostring" );

		LUA->PushCFunction( global::index );
		LUA->SetField( -2, "__index" );

		LUA->PushCFunction( global::newindex );
		LUA->SetField( -2, "__newindex" );

		LUA->PushCFunction( global::GetTable );
		LUA->SetField( -2, "GetTable" );

		LUA->PushCFunction( GetType );
		LUA->SetField( -2, "GetType" );

		LUA->PushCFunction( GetGroup );
		LUA->SetField( -2, "GetGroup" );

		LUA->PushCFunction( GetName );
		LUA->SetField( -2, "GetName" );

		LUA->PushCFunction( GetNetChannel );
		LUA->SetField( -2, "GetNetChannel" );

		LUA->PushCFunction( SetNetChannel );
		LUA->SetField( -2, "SetNetChannel" );

		LUA->PushCFunction( IsReliable );
		LUA->SetField( -2, "IsReliable" );

		LUA->PushCFunction( SetReliable );
		LUA->SetField( -2, "SetReliable" );

		LUA->PushCFunction( ReadFromBuffer );
		LUA->SetField( -2, "ReadFromBuffer" );

		LUA->PushCFunction( WriteToBuffer );
		LUA->SetField( -2, "WriteToBuffer" );

		LUA->PushCFunction( Process );
		LUA->SetField( -2, "Process" );

		LUA->Pop( 1 );

		LUA->CreateTable( );

		LUA->PushNumber( EnterPVS );
		LUA->SetField( -2, "EnterPVS" );

		LUA->PushNumber( LeavePVS );
		LUA->SetField( -2, "LeavePVS" );

		LUA->PushNumber( DeltaEnt );
		LUA->SetField( -2, "DeltaEnt" );

		LUA->PushNumber( PreserveEnt );
		LUA->SetField( -2, "PreserveEnt" );

		LUA->PushNumber( Finished );
		LUA->SetField( -2, "Finished" );

		LUA->PushNumber( Failed );
		LUA->SetField( -2, "Failed" );

		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "UpdateType" );



		LUA->PushNumber( NET_MESSAGE_BITS );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "NET_MESSAGE_BITS" );



		LUA->PushNumber( MAX_CUSTOM_FILES );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "MAX_CUSTOM_FILES" );

		LUA->PushNumber( MAX_FRAGMENT_SIZE );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "MAX_FRAGMENT_SIZE" );

		LUA->PushNumber( MAX_FILE_SIZE );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "MAX_FILE_SIZE" );



		LUA->PushNumber( RES_FATALIFMISSING );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "RES_FATALIFMISSING" );

		LUA->PushNumber( RES_PRELOAD );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "RES_PRELOAD" );



		LUA->PushNumber( FHDR_ZERO );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_ZERO" );

		LUA->PushNumber( FHDR_LEAVEPVS );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_LEAVEPVS" );

		LUA->PushNumber( FHDR_DELETE );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_DELETE" );

		LUA->PushNumber( FHDR_ENTERPVS );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_ENTERPVS" );



		LUA->PushNumber( SIGNONSTATE_NONE );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_NONE" );

		LUA->PushNumber( SIGNONSTATE_CHALLENGE );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_CHALLENGE" );

		LUA->PushNumber( SIGNONSTATE_CONNECTED );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_CONNECTED" );

		LUA->PushNumber( SIGNONSTATE_NEW );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_NEW" );

		LUA->PushNumber( SIGNONSTATE_PRESPAWN );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_PRESPAWN" );

		LUA->PushNumber( SIGNONSTATE_SPAWN );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_SPAWN" );

		LUA->PushNumber( SIGNONSTATE_FULL );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_FULL" );

		LUA->PushNumber( SIGNONSTATE_CHANGELEVEL );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_CHANGELEVEL" );



		LUA->PushNumber( net_NOP );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_NOP" );

		LUA->PushNumber( net_Disconnect );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_Disconnect" );

		LUA->PushNumber( net_File );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_File" );

		LUA->PushNumber( net_LastControlMessage );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_LastControlMessage" );


		LUA->PushNumber( net_Tick );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_Tick" );

		LUA->PushNumber( net_StringCmd );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_StringCmd" );

		LUA->PushNumber( net_SetConVar );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_SetConVar" );

		LUA->PushNumber( net_SignonState );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_SignonState" );


		LUA->PushNumber( svc_ServerInfo );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_ServerInfo" );

		LUA->PushNumber( svc_SendTable );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_SendTable" );

		LUA->PushNumber( svc_ClassInfo );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_ClassInfo" );

		LUA->PushNumber( svc_SetPause );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_SetPause" );

		LUA->PushNumber( svc_CreateStringTable );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_CreateStringTable" );

		LUA->PushNumber( svc_UpdateStringTable );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_UpdateStringTable" );

		LUA->PushNumber( svc_VoiceInit );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_VoiceInit" );

		LUA->PushNumber( svc_VoiceData );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_VoiceData" );

		LUA->PushNumber( svc_Print );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Print" );

		LUA->PushNumber( svc_Sounds );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Sounds" );

		LUA->PushNumber( svc_SetView );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_SetView" );

		LUA->PushNumber( svc_FixAngle );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_FixAngle" );

		LUA->PushNumber( svc_CrosshairAngle );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_CrosshairAngle" );

		LUA->PushNumber( svc_BSPDecal );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_BSPDecal" );

		LUA->PushNumber( svc_UserMessage );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_UserMessage" );

		LUA->PushNumber( svc_EntityMessage );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_EntityMessage" );

		LUA->PushNumber( svc_GameEvent );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GameEvent" );

		LUA->PushNumber( svc_PacketEntities );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_PacketEntities" );

		LUA->PushNumber( svc_TempEntities );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_TempEntities" );

		LUA->PushNumber( svc_Prefetch );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Prefetch" );

		LUA->PushNumber( svc_Menu );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Menu" );

		LUA->PushNumber( svc_GameEventList );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GameEventList" );

		LUA->PushNumber( svc_GetCvarValue );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GetCvarValue" );

		LUA->PushNumber( svc_CmdKeyValues );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_CmdKeyValues" );

		LUA->PushNumber( svc_GMod_ServerToClient );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GMod_ServerToClient" );

		LUA->PushNumber( SVC_LASTMSG );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SVC_LASTMSG" );


		LUA->PushNumber( clc_ClientInfo );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_ClientInfo" );

		LUA->PushNumber( clc_Move );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_Move" );

		LUA->PushNumber( clc_VoiceData );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_VoiceData" );

		LUA->PushNumber( clc_BaselineAck );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_BaselineAck" );

		LUA->PushNumber( clc_ListenEvents );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_ListenEvents" );

		LUA->PushNumber( clc_RespondCvarValue );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_RespondCvarValue" );

		LUA->PushNumber( clc_FileCRCCheck );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_FileCRCCheck" );

		LUA->PushNumber( clc_CmdKeyValues );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_CmdKeyValues" );

		LUA->PushNumber( clc_FileMD5Check );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_FileMD5Check" );

		LUA->PushNumber( clc_GMod_ClientToServer );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_GMod_ClientToServer" );

		LUA->PushNumber( CLC_LASTMSG );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "CLC_LASTMSG" );



		Register<NET_Tick>( LUA );
		Register<NET_StringCmd>( LUA );
		Register<NET_SetConVar>( LUA );
		Register<NET_SignonState>( LUA );

		Register<SVC_Print>( LUA );
		Register<SVC_ServerInfo>( LUA );
		Register<SVC_SendTable>( LUA );
		Register<SVC_ClassInfo>( LUA );
		Register<SVC_SetPause>( LUA );
		Register<SVC_CreateStringTable>( LUA );
		Register<SVC_UpdateStringTable>( LUA );
		Register<SVC_VoiceInit>( LUA );
		Register<SVC_VoiceData>( LUA );
		Register<SVC_Sounds>( LUA );
		Register<SVC_SetView>( LUA );
		Register<SVC_FixAngle>( LUA );
		Register<SVC_CrosshairAngle>( LUA );
		Register<SVC_BSPDecal>( LUA );
		Register<SVC_UserMessage>( LUA );
		Register<SVC_EntityMessage>( LUA );
		Register<SVC_GameEvent>( LUA );
		Register<SVC_PacketEntities>( LUA );
		Register<SVC_TempEntities>( LUA );
		Register<SVC_Prefetch>( LUA );
		// The 64-bit Garry's Mod protocol no longer instantiates svc_Menu.
		// There is consequently no engine vtable to borrow for this legacy message.
#if !defined ARCHITECTURE_X86_64
		Register<SVC_Menu>( LUA );
#endif
		Register<SVC_GameEventList>( LUA );
		Register<SVC_GetCvarValue>( LUA );
		Register<SVC_CmdKeyValues>( LUA );
		Register<SVC_GMod_ServerToClient>( LUA );

		Register<CLC_ClientInfo>( LUA );
		Register<CLC_Move>( LUA );
		Register<CLC_VoiceData>( LUA );
		Register<CLC_BaselineAck>( LUA );
		Register<CLC_ListenEvents>( LUA );
		Register<CLC_RespondCvarValue>( LUA );
		Register<CLC_FileCRCCheck>( LUA );
		Register<CLC_CmdKeyValues>( LUA );
		Register<CLC_FileMD5Check>( LUA );
		Register<CLC_GMod_ClientToServer>( LUA );
	}

	void Deinitialize( GarrysMod::Lua::ILuaBase *LUA )
	{
		UnRegister<NET_Tick>( LUA );
		UnRegister<NET_StringCmd>( LUA );
		UnRegister<NET_SetConVar>( LUA );
		UnRegister<NET_SignonState>( LUA );

		UnRegister<SVC_Print>( LUA );
		UnRegister<SVC_ServerInfo>( LUA );
		UnRegister<SVC_SendTable>( LUA );
		UnRegister<SVC_ClassInfo>( LUA );
		UnRegister<SVC_SetPause>( LUA );
		UnRegister<SVC_CreateStringTable>( LUA );
		UnRegister<SVC_UpdateStringTable>( LUA );
		UnRegister<SVC_VoiceInit>( LUA );
		UnRegister<SVC_VoiceData>( LUA );
		UnRegister<SVC_Sounds>( LUA );
		UnRegister<SVC_SetView>( LUA );
		UnRegister<SVC_FixAngle>( LUA );
		UnRegister<SVC_CrosshairAngle>( LUA );
		UnRegister<SVC_BSPDecal>( LUA );
		UnRegister<SVC_UserMessage>( LUA );
		UnRegister<SVC_EntityMessage>( LUA );
		UnRegister<SVC_GameEvent>( LUA );
		UnRegister<SVC_PacketEntities>( LUA );
		UnRegister<SVC_TempEntities>( LUA );
		UnRegister<SVC_Prefetch>( LUA );
#if !defined ARCHITECTURE_X86_64
		UnRegister<SVC_Menu>( LUA );
#endif
		UnRegister<SVC_GameEventList>( LUA );
		UnRegister<SVC_GetCvarValue>( LUA );
		UnRegister<SVC_CmdKeyValues>( LUA );
		UnRegister<SVC_GMod_ServerToClient>( LUA );

		UnRegister<CLC_ClientInfo>( LUA );
		UnRegister<CLC_Move>( LUA );
		UnRegister<CLC_VoiceData>( LUA );
		UnRegister<CLC_BaselineAck>( LUA );
		UnRegister<CLC_ListenEvents>( LUA );
		UnRegister<CLC_RespondCvarValue>( LUA );
		UnRegister<CLC_FileCRCCheck>( LUA );
		UnRegister<CLC_CmdKeyValues>( LUA );
		UnRegister<CLC_FileMD5Check>( LUA );
		UnRegister<CLC_GMod_ClientToServer>( LUA );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "UpdateType" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "NET_MESSAGE_BITS" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "MAX_CUSTOM_FILES" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "MAX_FRAGMENT_SIZE" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "MAX_FILE_SIZE" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "RES_FATALIFMISSING" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "RES_PRELOAD" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_ZERO" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_LEAVEPVS" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_DELETE" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "FHDR_ENTERPVS" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_NONE" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_CHALLENGE" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_CONNECTED" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_NEW" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_PRESPAWN" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_SPAWN" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_FULL" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SIGNONSTATE_CHANGELEVEL" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_NOP" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_Disconnect" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_File" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_LastControlMessage" );


		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_Tick" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_StringCmd" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_SetConVar" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "net_SignonState" );


		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_ServerInfo" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_SendTable" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_ClassInfo" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_SetPause" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_CreateStringTable" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_UpdateStringTable" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_VoiceInit" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_VoiceData" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Print" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Sounds" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_SetView" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_FixAngle" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_CrosshairAngle" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_BSPDecal" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_UserMessage" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_EntityMessage" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GameEvent" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_PacketEntities" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_TempEntities" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Prefetch" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_Menu" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GameEventList" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GetCvarValue" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_CmdKeyValues" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "svc_GMod_ServerToClient" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "SVC_LASTMSG" );


		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_ClientInfo" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_Move" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_VoiceData" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_BaselineAck" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_ListenEvents" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_RespondCvarValue" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_FileCRCCheck" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_CmdKeyValues" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_FileMD5Check" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "clc_GMod_ClientToServer" );

		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_GLOBAL, "CLC_LASTMSG" );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_REGISTRY, metaname );



		LUA->PushNil( );
		LUA->SetField( GarrysMod::Lua::INDEX_REGISTRY, table_name );
	}
}
