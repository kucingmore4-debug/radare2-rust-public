//! Demangler verification: C++ names via `r2anal` (the `demangle_cxx`
//! plugin) and Rust names via `r2bin::demangle` (the `demangle_rust`
//! plugin). The expected spellings are the ones the reference prints
//! in `is` output for symbols from `libgame.so` (arm64-v8a) and from a
//! scratch cdylib built with this toolchain — see the probes recorded
//! in the test comments.

#[test]
fn cxx_demangles_match_reference_spelling() {
    // From `r2 -q -c 'is' -- libgame.so` (reference):
    //   _ZNSt6vectorItSaItEE9push_backERKt ->
    //   std::vector<unsigned short, std::allocator<unsigned short> >::push_back(unsigned short const&)
    assert_eq!(
        r2anal::demangle::demangle("_ZNSt6vectorItSaItEE9push_backERKt").as_deref(),
        Some(
            "std::vector<unsigned short, std::allocator<unsigned short> >::push_back(unsigned short const&)"
        )
    );
    //   _ZNSt12_Vector_baseIfSaIfEED2Ev ->
    //   std::_Vector_base<float, std::allocator<float> >::~_Vector_base()
    assert_eq!(
        r2anal::demangle::demangle("_ZNSt12_Vector_baseIfSaIfEED2Ev").as_deref(),
        Some("std::_Vector_base<float, std::allocator<float> >::~_Vector_base()")
    );
    //   _ZSt10unexpectedv -> std::unexpected()
    assert_eq!(
        r2anal::demangle::demangle("_ZSt10unexpectedv").as_deref(),
        Some("std::unexpected()")
    );
    //   _ZSt13set_terminatePFvvE -> std::set_terminate(void (*)())
    assert_eq!(
        r2anal::demangle::demangle("_ZSt13set_terminatePFvvE").as_deref(),
        Some("std::set_terminate(void (*)())")
    );
    assert_eq!(r2anal::demangle::demangle("main"), None);
}

#[test]
fn rust_demangles_match_reference_spelling() {
    // Real v0 symbol from a scratch cdylib; the reference prints
    // `rustmangle::foo::bar` for it in `is` output.
    assert_eq!(
        r2bin::demangle::demangle_rust("_RNvNtCs5idftIiyDHi_10rustmangle3foo3bar").as_deref(),
        Some("rustmangle::foo::bar")
    );
    assert_eq!(
        r2bin::demangle::demangle_rust("_ZN3foo3bar17h0123456789abcdefE").as_deref(),
        Some("foo::bar")
    );
    assert_eq!(r2bin::demangle::demangle_rust("main"), None);
}

#[test]
fn java_demangles_match_reference() {
    // Probed with the reference `rabin2 -D java`:
    let cases = [
        (
            "nLoadSO(ZILjava/lang/String;)Z",
            "boolean nLoadSO (boolean, int, java.lang.String)",
        ),
        ("foo()V", "void foo ()"),
        ("bar(I[J)D", "double bar (int, long[])"),
        ("baz([[I)V", "void baz (int[][])"),
        (
            "qux(Ljava/util/List;)Ljava/lang/Object;",
            "java.lang.Object qux (java.util.List)",
        ),
        ("(I)V", "void (int)"),
        ("m(JD)J", "long m (long, double)"),
        ("foo(Lbad;)V", "void foo (bad)"),
    ];
    for (mangled, expected) in cases {
        assert_eq!(
            r2bin::demangle::demangle_java(mangled).as_deref(),
            Some(expected),
            "{mangled}"
        );
    }
    // Malformed descriptors stay untouched:
    for bad in [
        "foo",
        "foo(",
        "foo(I",
        "foo(V)V",
        "foo([V)V",
        "foo(L;)V",
        "foo(L.;)V",
        "foo(L/a;)V",
        "foo(La//b;)V",
        "foo()X",
    ] {
        assert_eq!(r2bin::demangle::demangle_java(bad), None, "{bad}");
    }
}

#[test]
fn objc_demangles_match_reference() {
    // Probed with the reference `rabin2 -D objc`:
    let cases = [
        ("_OBJC_Class_Foo", "class Foo"),
        ("_OBJC_CLASS_$_Foo", "class Foo"),
        ("_OBJC_IVAR_$_Foo.bar", "field int Foo::bar"),
        ("_OBJC_IVAR_$_Foo", "field int Foo::(null)"),
        ("+[Foo bar]", "static int Foo::bar()"),
        ("-[Foo bar]", "public int Foo::bar()"),
        ("-[Foo bar:baz:qux:]", "public int Foo::bar(int, int, int)"),
        ("-[Foo bar", "public int Foo::bar()"),
        ("_i_Foo__bar_baz", "public int Foo::bar(int)"),
        ("_c_Foo__bar", "static int Foo::bar()"),
    ];
    for (mangled, expected) in cases {
        assert_eq!(
            r2bin::demangle::demangle_objc(mangled).as_deref(),
            Some(expected),
            "{mangled}"
        );
    }
    for bad in ["_OBJC_METACLASS_$_Foo", "-[Foo]", "_i_Foo_bar", "plain"] {
        assert_eq!(r2bin::demangle::demangle_objc(bad), None, "{bad}");
    }
}

#[test]
fn msvc_demangles_match_reference() {
    // Probed with the reference `rabin2 -D msvc`:
    let cases = [
        ("?foo@@YAXXZ", "void __cdecl foo(void)"),
        ("?foo@@YAHXZ", "int __cdecl foo(void)"),
        ("?foo@@YAXH@Z", "void __cdecl foo(int)"),
        ("?foo@@YAXPEAD@Z", "void __cdecl foo(char *)"),
        ("?foo@@YAXPBD@Z", "void __cdecl foo(char const *)"),
        (
            "?bar@MyClass@@QAEXXZ",
            "public: void __thiscall MyClass::bar(void)",
        ),
        (
            "?bar@MyClass@@QAEHH@Z",
            "public: int __thiscall MyClass::bar(int)",
        ),
        (
            "?bar@MyClass@@QBEXXZ",
            "public: void __thiscall MyClass::bar(void) const",
        ),
        ("?var@@3HA", "int var"),
        ("?var@@3HB", "int const var"),
        ("?var@@3PAHA", "int *var"),
        ("?var@@3PAXA", "void *var"),
        ("?var@@2HA", "public: static int var"),
        ("?var@@0HA", "private: static int var"),
        (
            "??0MyClass@@QAE@XZ",
            "public: __thiscall MyClass::MyClass(void)",
        ),
        (
            "??1MyClass@@QAE@XZ",
            "public: __thiscall MyClass::~MyClass(void)",
        ),
        ("?func@NS@@YAXXZ", "void __cdecl NS::func(void)"),
        ("?func@NS1@NS2@@YAXXZ", "void __cdecl NS2::NS1::func(void)"),
        ("?foo@@YAX_J@Z", "void __cdecl foo(__int64)"),
        ("?foo@@YAX_NXZ", "void __cdecl foo(bool, void)"),
        ("?foo@@YAXHXZ", "void __cdecl foo(int, void)"),
        ("?foo@@YAH_NXZ", "int __cdecl foo(bool, void)"),
        ("?foo@@YAX_NHXZ", "void __cdecl foo(bool, int, void)"),
        ("?f@@YAXH$$V@Z", "void __cdecl f(int, )"),
        ("??2@YAPAXI@Z", "void * __cdecl operator new(unsigned int)"),
        ("?foo@@YAXAAH@Z", "void __cdecl foo(int &)"),
        ("?foo@@YAXABH@Z", "void __cdecl foo(int const &)"),
        ("?foo@@YGXXZ", "void __stdcall foo(void)"),
        ("?foo@@YIXXZ", "void __fastcall foo(void)"),
        ("?foo@@YAXVFoo@@@Z", "void __cdecl foo(class Foo)"),
        (
            "?bar@C@@QAEXAAVC@@@Z",
            "public: void __thiscall C::bar(class C &)",
        ),
        ("?f@@YAXPAVFoo@@@Z", "void __cdecl f(class Foo *)"),
        ("?g@@YAHQAH@Z", "int __cdecl g(int *const)"),
        ("?h@@YAXPAY0BA@H@Z", "void __cdecl h(int (*)[16])"),
        ("?tmpl@?$Vec@H@@YAXH@Z", "void __cdecl Vec<int>::tmpl(int)"),
        ("??_7Foo@@6B@", "const Foo::`vftable'"),
        (
            "??_EFOO@@UAEPAXI@Z",
            "public: virtual void * __thiscall FOO::`vector deleting dtor'(unsigned int)",
        ),
        ("?foo@@YAX$$CBH@Z", "void __cdecl foo(int const)"),
        ("?foo@@YA$$CBHXZ", "int const __cdecl foo(void)"),
        (
            "?foo@@YAXP6AHXZ@Z",
            "void __cdecl foo(int (__cdecl *)(void))",
        ),
        (
            "?foo@@YAXP6AHH@Z@Z",
            "void __cdecl foo(int (__cdecl *)(int))",
        ),
        ("?foo@@YAX$$QAH@Z", "void __cdecl foo(int &&)"),
        ("?foo@@YAX$$T@Z", "void __cdecl foo(std::nullptr_t)"),
        (
            "?foo@@YAX_Z@Z",
            "void __cdecl foo(long double(64 bit precision))",
        ),
        ("?foo@@9", "extern \"C\" foo"),
        ("?x@@6B@", "const x"),
        ("?foo@@_YAXXZ", "void __cdecl foo(void)"),
        ("?foo@@YAXW4E@Foo@@Z", "void __cdecl foo(enum Foo::E)"),
        ("?f@@YAXVFoo@@0@Z", "void __cdecl f(class Foo, class Foo)"),
        (
            "?f@@YAXPAVFoo@@0@Z",
            "void __cdecl f(class Foo *, class Foo *)",
        ),
        ("?foo@C@@SAXXZ", "public: static void __cdecl C::foo(void)"),
        ("?foo@C@@RAEXXZ", "public: void __thiscall C::foo(void)"),
        (
            "?foo@C@@QBEGXZ",
            "public: unsigned short __thiscall C::foo(void) const",
        ),
        ("?f@@YAXP6A?AHXZ@Z", "void __cdecl f(int (__cdecl *)(void))"),
        (
            "?f@?A0x1234@YAXXZ",
            "void __cdecl `anonymous namespace'::f(void)",
        ),
        (
            "?f@??0Foo@@QAE@XZ@YAXXZ",
            "void __cdecl `public: __thiscall Foo::f(void)'::f(void)",
        ),
        ("N3foo3barE", "foo::bar"),
    ];
    for (mangled, expected) in cases {
        assert_eq!(
            r2bin::demangle::demangle_msvc(mangled).as_deref(),
            Some(expected),
            "{mangled}"
        );
    }
    // The reference leaves these untouched (`rabin2 -D msvc` echoes them):
    for bad in [
        "?metadata",
        "foo",
        "?foo",
        "?foo@@",
        "?foo@@YAXX",
        "?var@@3PEAH",
        "?var@@3H",
        "?x@@3QAH",
        "?foo@@YQXXZ",
        "?foo@@YAXAEH@Z",
        "?foo@@YAXPEAPEA@@Z",
        "?foo@@YAX$$DBH@Z",
        "?foo@@YAXHAA0@Z",
        "?g@N@@YAX0@Z",
        "?f@@YAXVFoo@@1@Z",
        "?f@@YAXP8Foo@@EAHXZ@Z",
        "?foo@@YAX$$CPAH@Z",
        "?foo@@YAXAA_@Z",
        "?f@@YAXPP6AHXZ@Z",
    ] {
        assert_eq!(r2bin::demangle::demangle_msvc(bad), None, "{bad}");
    }
}

#[test]
fn swift_demangles_match_reference() {
    // Expected spellings are the reference's own R2R cases in
    // test/db/formats/mangling/swift (`iD swift ...` with
    // `bin.demangle.trylib=false`, i.e. the internal demangler this
    // port reproduces).
    let cases = [
        ("$sSi", "Swift.Int"),
        ("$sSd", "Swift.Double"),
        ("$sSf", "Swift.Float"),
        ("$sSb", "Swift.Bool"),
        ("$sSu", "Swift.UInt"),
        ("$sSS", "Swift.String"),
        ("$sSa", "Swift.Array"),
        ("$sSq", "Swift.Optional"),
        ("$sSD", "Swift.Dictionary"),
        ("$sSH", "Swift.Set"),
        ("_$sSo8UIButtonC", "__C.UIButton"),
        ("_$sSo11UITableViewC", "__C.UITableView"),
        ("_TtCs12_SwiftObject", "Swift._SwiftObject"),
        ("_TtCs7_NSZone", "Swift._NSZone"),
        (
            "_$s10HomeWallet0A13DeeplinkModelV10launchIDFASSSgvM",
            "HomeWallet.DeeplinkModel.launchIDFA(...SgvM)",
        ),
        (
            "_$s10HomeWallet0A12FileProviderC013getContentsOfC04with4type10Foundation4DataVSgSS_SStF",
            "HomeWallet.FileProvider.getContentsOf.with.type__String(...tF)",
        ),
        (
            "_$s10HomeWallet0A13DeeplinkModelV6pageIdSSSgvpfi",
            "HomeWallet.DeeplinkModel.pageId(...Sgvpfi)",
        ),
        (
            "_$s10CartFacade0aB13ModalItemViewC14moreItemsLabelSo7UILabelCSgvgTq",
            "CartFacade.'.ModalItemView.moreItemsLabel.UILabel(...gvgTq)",
        ),
        (
            "$s9CryptoKit4P384O12KeyAgreementO07PrivateD0V20compactRepresentableAGSb_tcfC",
            "CryptoKit.P384.KeyAgreement.Private(...cfC)",
        ),
        (
            "$s9CryptoKit8Curve448O7SigningO9PublicKeyV17rawRepresentationAGx_tKc10Foundation15ContiguousBytesRzlufC",
            "CryptoKit.Curve448.Signing.PublicKey.rawRepresentation.Foundation.ContiguousBytes(...lufC)",
        ),
        (
            "s9CryptoKit8Curve448O7SigningO9PublicKeyV16isValidSignature_3forSbx_q_t10Foundation12DataProtocolRzAjKR_r0_lF",
            "CryptoKit.Curve448.Signing.PublicKey.isValidSignature.for.Foundation.DataProtocol...r0_lF",
        ),
        (
            "$s9CryptoKit8Curve448O7SigningO9PublicKeyV17rawRepresentation10Foundation4DataVvg",
            "CryptoKit.Curve448.Signing.PublicKey.rawRepresentation.Foundation.Data...Vvg",
        ),
        (
            "s16IOSSecuritySuite11FailedCheckO30restrictedDirectoriesWriteableyA2CmFWC",
            "IOSSecuritySuite.FailedCheck.restrictedDirectoriesWriteable(...A2CmFWC)",
        ),
        (
            "s16IOSSecuritySuiteAAC14denySymbolHook_2at10imageSlideySS_SPySo11mach_headerVGSitFZ",
            "IOSSecuritySuite..denySymbolHook.at.imageSlide(...eaderVGSitFZ)",
        ),
        (
            "s16IOSSecuritySuiteAAC16amIRuntimeHooked13dyldAllowList14detectionClass8selector02isJ6MethodSbSaySSG_yXlXp10ObjectiveC8SelectorVSbtFZ",
            "IOSSecuritySuite..amIRuntimeHooked.dyldAllowList(...XlXp10ObjectiveC8SelectorVSbtFZ)",
        ),
    ];
    for (mangled, expected) in cases {
        assert_eq!(
            r2bin::demangle::demangle_swift(mangled).as_deref(),
            Some(expected),
            "{mangled}"
        );
    }
    // The long PasswordCheck symbol demangles only up to the
    // internal demangler's give-up point, like the reference.
    assert_eq!(
        r2bin::demangle::demangle_swift(
            "_$s13PasswordCheck11ContentViewV4bodyQrvg7SwiftUI05TupleD0VyAE0D0PAEE7paddingyQrAE4EdgeO3SetV_12CoreGraphics7CGFloatVSgtFQOyAE4TextV_Qo__AiEEAJyQrAN_ARtFQOyAiEE14textFieldStyleyQrqd__AE0oqR0Rd__lFQOyAE06SecureQ0VyATG_AE013RoundedBorderoqR0VQo__Qo_AiEE5alert11isPresented7contentQrAE7BindingVySbG_AE5AlertVyXEtFQOyAE6ButtonVyAiEE12cornerRadius_11antialiasedQrAQ_SbtFQOyAiEE15foregroundColoryQrAE5ColorVSgFQOyAiEE10background_20ignoresSafeAreaEdgesQrqd___ANtAE05ShapeR0Rd__lFQOyAU_A17_Qo__Qo__Qo_G_Qo_tGyXEfU_yycfU_"
        )
        .as_deref(),
        Some(
            "PasswordCheck.ContentView.body.SwiftUI.Tuple...D0VyAE0D0PAEE7paddingyQrAE4EdgeO3SetV_12CoreGraphics7CGFloatVSgtFQOyAE4TextV_Qo__AiEEAJyQrAN_ARtFQOyAiEE14textFieldStyleyQrqd__AE0oqR0Rd__lFQOyAE06SecureQ0VyATG_AE013RoundedBorderoqR0VQo__Qo_AiEE5alert11isPresented7contentQrAE7BindingVySbG_AE5AlertVyXEtFQOyAE6ButtonVyAiEE12cornerRadius_11antialiasedQrAQ_SbtFQOyAiEE15foregroundColoryQrAE5ColorVSgFQOyAiEE10background_20ignoresSafeAreaEdgesQrqd___ANtAE05ShapeR0Rd__lFQOyAU_A17_Qo__Qo__Qo_G_Qo_tGyXEfU_yycfU_"
        )
    );
    // Non-Swift names are left alone; the internal demangler is
    // sloppy enough to read `_ZN3foo3barE` as `foo.bar`, which the
    // reference does too (`iD swift _ZN3foo3barE` -> `foo.bar`).
    for bad in ["main", "", "TIFFOpen"] {
        assert_eq!(r2bin::demangle::demangle_swift(bad), None, "{bad}");
    }
    assert_eq!(
        r2bin::demangle::demangle_swift("_ZN3foo3barE").as_deref(),
        Some("foo.bar")
    );
}
