# @title Find and Apply WinMain
# @category Analysis
# @keybinding
# @menupath Analysis.Find and Apply WinMain
# @toolbar
# @description 32bit PE の entry 付近から WinMain を発見しシグネチャを適用する (Ghidra 9.x〜12.x 対応)

"""
find_apply_winmain.py — Ghidra Script Manager 用 WinMain 自動定義スクリプト
=============================================================================

動作環境:
  Ghidra 9.x (Jython) / 10.x / 11.x / 12.x (PyGhidra 3.0 / Python 3)

修正履歴:
  Fix 1: FunctionUpdateType のパス変更 (9.x→11.x→12.x で 3 回変化)
         9.x / 12.x : Function の内部 enum (Function.FunctionUpdateType)
         10.x / 11.x: 独立トップレベルクラス (FunctionUpdateType)
         → try/except で両パスを吸収

  Fix 2: filter()[0] の Python 2 → 3 非互換
         → next() + ジェネレータ式に置き換え

  Fix 3: FlowType 静的フィールドの継承解決の差異
         UNCONDITIONAL_CALL/JUMP の実体は RefType に定義されている
         → RefType.UNCONDITIONAL_CALL を直接参照

  Fix 4: val.getClass() == Scalar による JPype クラス比較バグ
         → isinstance(val, Scalar) を使用

  Fix 5: SymbolTable.getSymbol(String) の 1引数版が Ghidra 11.x以降に存在しない
         → getGlobalSymbols(String) を使用

  Fix 6: import __main__ as flatapi の廃止 (Ghidra 12.x / PyGhidra 3.0)
         Ghidra 9.x〜11.x ではスクリプトが __main__ として実行されフラットAPIが
         __main__ に注入されていたため import __main__ as flatapi が機能した。
         Ghidra 12.x では PyGhidra 3.0 がスクリプトを独立モジュールとして実行し
         __main__ とスクリプトのモジュールが別物になるため
         AttributeError: module '__main__' has no attribute 'getCurrentProgram' が発生する。
         → import __main__ を廃止し、フラットAPI関数をスクリプト内で直接呼び出す。
           Python のグローバル名前解決はスクリプト自身の globals() を参照するため
           Ghidra がそこに注入したフラットAPIが全バージョン (9.x〜12.x) で正しく解決される。

  Fix 7: getOpObjects(0)[0] の返す型が Scalar と Address で異なる問題
         Ghidra が PUSH の即値オペランドを「既知のアドレス (シンボル付き)」と認識した場合、
         getOpObjects(0)[0] は Scalar ではなく Address (GenericAddress) を返す。
         (例: PUSH 0x00400000 が IMAGE_DOS_HEADER_00400000 ラベル付きの場合)
         isinstance(val, Scalar) が False になり WinMain を発見できなくなる。
         → Scalar なら getValue()、Address なら getOffset() で値を取り出す共通ヘルパーで対応。
         Ghidra 9.x〜11.x ではスクリプトが __main__ として実行されフラットAPIが
         __main__ に注入されていたため import __main__ as flatapi が機能した。
         Ghidra 12.x では PyGhidra 3.0 がスクリプトを独立モジュールとして実行し
         __main__ とスクリプトのモジュールが別物になるため
         AttributeError: module '__main__' has no attribute 'getCurrentProgram' が発生する。
         → import __main__ を廃止し、フラットAPI関数をスクリプト内で直接呼び出す。
           Python のグローバル名前解決はスクリプト自身の globals() を参照するため
           Ghidra がそこに注入したフラットAPIが全バージョン (9.x〜12.x) で正しく解決される。
"""

# ── インポート (Fix 1, Fix 3) ────────────────────────────────────────────────

from ghidra.app.services import DataTypeManagerService
from ghidra.program.model.address import AddressSet
try:
    # Ghidra 10.x / 11.x: FunctionUpdateType はトップレベルの独立クラス
    from ghidra.program.model.listing import FunctionUpdateType
except ImportError:
    # Ghidra 9.x / 12.x: FunctionUpdateType は Function インターフェースのネスト型
    # (Ghidra 12.x で独立クラスが削除され、ネスト型に戻った)
    from ghidra.program.model.listing import Function as _Function
    FunctionUpdateType = _Function.FunctionUpdateType
from ghidra.program.model.listing import ParameterImpl
from ghidra.program.model.listing import ReturnParameterImpl
from ghidra.program.model.address import Address as _JavaAddress
from ghidra.program.model.scalar import Scalar
from ghidra.program.model.symbol import RefType                      # Fix 3: 旧 FlowType (定数の実体は RefType)
from ghidra.program.model.symbol import SourceType


# ── WinMain アドレスの探索 ────────────────────────────────────────────────────

def get_winmain_address():
    """
    entry シンボル付近のパターンから WinMain のアドレスを返す。

    想定するアセンブリ構造:
      entry:
          CALL  <CRT_init>       ; UNCONDITIONAL_CALL
          JMP   <somewhere>      ; UNCONDITIONAL_JUMP

      <somewhere> 付近 (+0x200 以内):
          PUSH  <IMAGE_BASE>     ; 0x68 XX XX XX 00
          CALL  WinMain          ; 0xE8 ...
    """
    current_program = getCurrentProgram()  # Fix 6: flatapi. 廃止 → 直接呼び出し

    # Fix 5: getSymbol(String) 1引数版は Ghidra 11.x に存在しない
    #        getGlobalSymbols(String) → List[Symbol] を使用する
    entry_symbols = list(current_program.getSymbolTable().getGlobalSymbols('entry'))
    if not entry_symbols:
        print('[WARN] entry シンボルが見つかりませんでした')
        return None
    entry = entry_symbols[0]

    inst = getInstructionAt(entry.getAddress())  # Fix 6
    if inst is None:
        print('[WARN] entry アドレスに命令がありません')
        return None

    # Fix 3: UNCONDITIONAL_CALL は RefType で定義されている
    if inst.getFlowType() != RefType.UNCONDITIONAL_CALL:
        print('[WARN] entry の第1命令が CALL ではありません: {}'.format(inst.getFlowType()))
        return None

    next_inst = inst.getNext()
    if next_inst is None:
        return None

    # 元コードは UNCONDITIONAL_JUMP のみを想定していたが、
    # MSVC CRT スタートアップでは CALL_TERMINATOR (noreturn 関数への CALL) が
    # JMP の代わりに使われる場合がある。
    # CALL_TERMINATOR の getFlows()[0] も同様に検索起点として使用できる。
    next_flow = next_inst.getFlowType()
    if next_flow not in (RefType.UNCONDITIONAL_JUMP, RefType.CALL_TERMINATOR):
        print('[WARN] entry の第2命令が JMP でも CALL_TERMINATOR でもありません: {}'.format(next_flow))
        return None

    image_base         = current_program.getImageBase().getOffset()
    search_start_addr  = next_inst.getFlows()[0]
    search_end_addr    = search_start_addr.add(0x200)
    search_range       = AddressSet(search_start_addr, search_end_addr)

    # PUSH IMAGE_BASE (0x68 XX XX XX 00) + CALL (0xE8) のバイトパターンを検索
    hits = findBytes(search_range, '\x68\x00.{3}\xe8', 0, 1)  # Fix 6
    for hit_address in hits:
        inst_push = getInstructionAt(hit_address)  # Fix 6
        if inst_push is None:
            continue
        operands = inst_push.getOpObjects(0)
        if not operands:
            continue
        val = operands[0]

        # Fix 7: getOpObjects(0)[0] は解析状態によって Scalar か Address を返す。
        #   未解析 / シンボルなし → Scalar     → getValue()  で数値取得
        #   解析済 / シンボルあり → Address    → getOffset() で数値取得
        #   (例: PUSH 0x00400000 が IMAGE_DOS_HEADER_00400000 ラベル付きの場合 Address になる)
        if isinstance(val, Scalar):
            push_val = val.getValue()
        elif isinstance(val, _JavaAddress):
            push_val = val.getOffset()
        else:
            continue

        if push_val == image_base:
            inst_call = inst_push.getNext()
            if inst_call is None:
                continue
            if inst_call.getFlowType() == RefType.UNCONDITIONAL_CALL:  # Fix 3
                return inst_call.getFlows()[0]


# ── WinMain シグネチャの適用 ───────────────────────────────────────────────────

def apply_winmain_signature(address):
    """
    発見した WinMain アドレスに __stdcall 呼び出し規約と
    4つのパラメータ (hInstance, hPrevInstance, lpCmdLine, nShowCmd) を適用する。
    """
    func = getFunctionAt(address)  # Fix 6
    if func is None:
        print('[WARN] アドレス {} に関数が定義されていません。先に関数を作成してください。'.format(address))
        return

    current_program = getCurrentProgram()  # Fix 6
    service = getState().getTool().getService(DataTypeManagerService)  # Fix 6

    # Fix 2: Python 3 の filter() はイテレータを返すため [0] は TypeError になる
    #        next() + ジェネレータ式に置き換える
    dt_manager = next(
        (x for x in service.getDataTypeManagers() if x.getName() == 'windows_vs12_32'),
        None
    )
    if dt_manager is None:
        print('[WARN] データ型マネージャ "windows_vs12_32" が見つかりません。')
        print('       Ghidra の File > Parse C Source でライブラリをロードしてください。')
        return

    dt_hinstance = dt_manager.getDataType('/WinDef.h/HINSTANCE')
    dt_lpstr     = dt_manager.getDataType('/winnt.h/LPSTR')
    dt_int       = dt_manager.getDataType('/int')

    if None in (dt_hinstance, dt_lpstr, dt_int):
        print('[WARN] 必要なデータ型が見つかりません。型定義を確認してください。')
        return

    ret_type = ReturnParameterImpl(dt_int, current_program)

    # SourceType.USER_DEFINED を直接参照 (enum 値のアクセスを明示化)
    param1 = ParameterImpl('hInstance',     dt_hinstance, current_program, SourceType.USER_DEFINED)
    param2 = ParameterImpl('hPrevInstance', dt_hinstance, current_program, SourceType.USER_DEFINED)
    param3 = ParameterImpl('lpCmdLine',     dt_lpstr,     current_program, SourceType.USER_DEFINED)
    param4 = ParameterImpl('nShowCmd',      dt_int,       current_program, SourceType.USER_DEFINED)

    func.updateFunction(
        '__stdcall',
        ret_type,
        FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,            # Fix 1
        True,
        SourceType.USER_DEFINED,
        param1, param2, param3, param4
    )


# ── エントリポイント ───────────────────────────────────────────────────────────

def main():
    winmain_address = get_winmain_address()
    if winmain_address is None:
        print('[INFO] WinMain が見つかりませんでした。')
        return

    print('[INFO] WinMain を発見しました: {}'.format(winmain_address))
    createLabel(winmain_address, 'WinMain', False)  # Fix 6
    apply_winmain_signature(winmain_address)
    print('[INFO] WinMain シグネチャの適用が完了しました。')


if __name__ == '__main__':
    main()
