"""Resolve the SDK virtual methods from the current server's class tables."""

from ida_analyze_util import _inspect_function_via_mcp, _output_for_symbol, preprocess_vtable_via_mcp, write_func_yaml
from ida_preprocessor_scripts._engine_private_globals_common import run_walk

# asIScriptModule orders GetEngine, SetName, GetName, Discard, AddScriptSection, Build.
DISCARD_SLOT = 3
BUILD_SLOT = 5
BUILD_ERROR = "The module is still in use and cannot be rebuilt. Discard it and request another module"

# Some PE builds omit asCModule RTTI. Anchor Build by its own diagnostic,
# then verify that a constructor installs the inferred table address point.
STRIPPED_MODULE_TABLE = """
tables = set()
for string in idautils.Strings():
    if str(string) != values['diagnostic']:
        continue
    for use in idautils.DataRefsTo(string.ea):
        build = ida_funcs.get_func(use)
        if not build:
            continue
        for slot in idautils.DataRefsTo(build.start_ea):
            if not is_readable_data(slot) or ida_bytes.get_dword(slot) != build.start_ea:
                continue
            table = slot - 4 * values['build_slot']
            for ref in idautils.DataRefsTo(table):
                if (idc.print_insn_mnem(ref) == 'mov'
                    and idc.get_operand_type(ref, 0) == idaapi.o_phrase
                    and idc.get_operand_type(ref, 1) == idaapi.o_imm
                    and idc.get_operand_value(ref, 1) == table):
                    tables.add(table)
if len(tables) == 1:
    target = ida_bytes.get_dword(tables.pop() + 4 * values['discard_slot'])
    function = ida_funcs.get_func(target)
    result = {'entry': target} if function and function.start_ea == target else {}
else:
    result = {}
"""


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    # Invalidate follows the destructor (one MSVC entry, two Itanium ABI entries).
    targets = (("CASModule", "Invalidate", 1 if platform == "windows" else 2), ("asCModule", "Discard", DISCARD_SLOT))
    for owner, method, index in targets:
        name = f"{owner}_{method}"
        output = _output_for_symbol(expected_outputs, name)
        table = await preprocess_vtable_via_mcp(session, owner, image_base, platform, debug=debug)
        if table and index in table["vtable_entries"]:
            entry = int(table["vtable_entries"][index], 0)
        elif not table and platform == "windows" and owner == "asCModule":
            evidence = await run_walk(
                session,
                STRIPPED_MODULE_TABLE,
                {"diagnostic": BUILD_ERROR, "build_slot": BUILD_SLOT, "discard_slot": DISCARD_SLOT},
            )
            entry = evidence.get("entry")
        else:
            return False
        if not output or not entry:
            return False
        candidate = await _inspect_function_via_mcp(session, entry, image_base, name)
        if not candidate or int(candidate["func_va"], 0) != entry:
            return False
        fields = {key: candidate[key] for key in ("func_va", "func_rva", "func_size")}
        write_func_yaml(
            output,
            {
                "func_name": name,
                **fields,
                "vtable_name": owner,
                "vfunc_offset": hex(index * 4),
                "vfunc_index": index,
                "vfunc_sig": candidate["func_sig"],
            },
        )
    return True
