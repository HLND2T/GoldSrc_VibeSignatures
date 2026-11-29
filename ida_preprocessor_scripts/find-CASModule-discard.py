"""Locate the Sven wrapper and AngelScript discard bodies on 32-bit servers."""

from ida_analyze_util import (
    _enrich_vfunc_from_vtable_data,
    _output_for_symbol,
    preprocess_func_xrefs_via_mcp,
    preprocess_vtable_via_mcp,
    write_func_yaml,
)
from ida_preprocessor_scripts._engine_private_globals_common import run_walk

BODY_SIGNATURES = {
    "windows": {
        # Switch the active wrapper and dispatch m_pModule->Discard().
        "CASModule_Invalidate": "89 68 18 8B 4D 08 8B 01 FF 50 0C",
        # Clear the engine's last-module pointer when it equals this.
        "asCModule_Discard": "39 BE 44 05 00 00 75 ?? C7 86 44 05 00 00 00 00 00 00",
    },
    "linux": {
        # Restore the previous active wrapper and clear this->m_pModule.
        "CASModule_Invalidate": "89 ?? 18 C7 46 08 00 00 00 00",
        # Compare the last-module pointer to this before removing the module.
        "asCModule_Discard": "3B BE 44 05 00 00 0F 84 ?? ?? ?? ?? 89 7C 24 ??",
    },
}

# The stripped MSVC build can omit RTTI. A constructor still installs the
# address point with mov [object], offset vftable. Count entries back to it.
MSVC_SLOT = """
target = values['target']
indices = set()
for slot in idautils.DataRefsTo(target):
    if ida_bytes.get_dword(slot) != target:
        continue
    entry = slot
    while ida_funcs.get_func(ida_bytes.get_dword(entry)):
        if any(idc.print_insn_mnem(ref) == 'mov'
               and idc.get_operand_type(ref, 0) in (idaapi.o_phrase, idaapi.o_displ)
               and idc.get_operand_type(ref, 1) == idaapi.o_imm
               and idc.get_operand_value(ref, 1) == entry
               for ref in idautils.DataRefsTo(entry)):
            indices.add((slot - entry) // 4)
            break
        entry -= 4
result = {'indices': sorted(indices)}
"""


async def preprocess_skill(
    session, skill_name, expected_outputs, old_yaml_map, new_binary_dir, platform, image_base, debug=False
):
    for name, signature in BODY_SIGNATURES[platform].items():
        output = _output_for_symbol(expected_outputs, name)
        candidate = await preprocess_func_xrefs_via_mcp(
            session=session,
            func_name=name,
            xref_strings=None,
            xref_gvs=None,
            xref_signatures=[signature],
            xref_funcs=None,
            exclude_funcs=None,
            exclude_strings=None,
            exclude_gvs=None,
            exclude_signatures=None,
            new_binary_dir=new_binary_dir,
            platform=platform,
            image_base=image_base,
            debug=debug,
        )
        if not output or not candidate:
            return False
        owner = name.split("_", 1)[0]
        table = await preprocess_vtable_via_mcp(session, owner, image_base, platform, debug=debug)
        enriched = _enrich_vfunc_from_vtable_data(candidate, owner, table)
        if enriched:
            index = enriched["vfunc_index"]
        elif platform == "windows" and not table:
            evidence = await run_walk(session, MSVC_SLOT, {"target": int(candidate["func_va"], 0)})
            indices = evidence.get("indices", [])
            if len(indices) != 1:
                return False
            index = indices[0]
        else:
            return False
        fields = {key: candidate[key] for key in ("func_va", "func_rva", "func_size")}
        write_func_yaml(
            output,
            {
                "func_name": name,
                **fields,
                "vtable_name": owner,
                "vfunc_offset": hex(4 * index),
                "vfunc_index": index,
                "vfunc_sig": candidate["func_sig"],
            },
        )
    return True
