use anyhow::{Result, anyhow, bail};

use crate::emu::jni::JniHandle;
use crate::qsec::QSecVm;
use crate::qsec::jni_impl::SignResult;

fn call_native(
    vm: &mut QSecVm,
    class_name: &str,
    method_name: &str,
    sig: &str,
    this_or_class: JniHandle,
    extra_args: &[u64],
) -> Result<u64> {
    let fn_ptr = vm
        .emu
        .ctx()
        .jni
        .lookup_native(class_name, method_name, sig)
        .ok_or_else(|| {
            anyhow!(
                "Native method not registered: {}->{}{}",
                class_name,
                method_name,
                sig
            )
        })?;
    let env_ptr = vm.emu.ctx().jni.jnienv_ptr;
    let mut args = Vec::with_capacity(2 + extra_args.len());
    args.push(env_ptr);
    args.push(this_or_class);
    args.extend_from_slice(extra_args);
    vm.emu.call_function(fn_ptr, &args)
}

pub fn fekit_init(vm: &mut QSecVm, uin: &str) -> Result<()> {
    {
        let b = &mut vm.emu.ctx_mut().bridge;
        b.uin = uin.to_string();
    }

    init_safe_mode(vm, false)?;

    let ctx = vm
        .emu
        .ctx_mut()
        .jni
        .new_instance("android/content/Context", None);

    let logger = vm.unique_instance("com/tencent/mobileqq/fe/IFEKitLog");
    dtn_init_log(vm, ctx, logger)?;
    dtn_init_global_config(vm, uin)?;
    dtn_init_context(vm, ctx)?;
    dtn_init_uin(vm, uin)?;

    qsec_do_something(vm, ctx)?;
    dtn_init_finally(vm)?;

    // Register ChannelProxy and notify channel readiness when supported by libfekit.so
    let proxy = vm.unique_instance("com/tencent/mobileqq/channel/ChannelProxy");
    let _ = channel_set_proxy(vm, proxy);
    channel_on_channel_ready(vm)?;

    let qua = vm.env_data().qua.clone();
    let fe_ver = vm.env_data().fe_version.clone();
    channel_init_report(vm, &qua, &fe_ver)?;
    channel_on_msf_connected(vm)?;

    Ok(())
}

pub fn init_safe_mode(vm: &mut QSecVm, safe: bool) -> Result<()> {
    let this = vm.unique_instance("com/tencent/mobileqq/sign/QQSecuritySign");
    let _ = call_native(
        vm,
        "com/tencent/mobileqq/sign/QQSecuritySign",
        "initSafeMode",
        "(Z)V",
        this,
        &[u64::from(safe)],
    )?;
    Ok(())
}

#[allow(dead_code)]
pub fn dispatch_event(vm: &mut QSecVm, cmd: &str, uin: &str) -> Result<()> {
    let this = vm.unique_instance("com/tencent/mobileqq/sign/QQSecuritySign");
    let s_cmd = vm.emu.ctx_mut().jni.new_string(cmd);
    let s_uin = vm.emu.ctx_mut().jni.new_string(uin);
    let cb = vm.unique_instance("com/tencent/mobileqq/fe/EventCallback");

    if call_native(
        vm,
        "com/tencent/mobileqq/sign/QQSecuritySign",
        "dispatchEvent",
        "(Ljava/lang/String;Ljava/lang/String;Lcom/tencent/mobileqq/fe/EventCallback;)V",
        this,
        &[s_cmd, s_uin, cb],
    )
    .is_ok()
    {
        return Ok(());
    }

    let _ = call_native(
        vm,
        "com/tencent/mobileqq/sign/QQSecuritySign",
        "dispatchEvent",
        "(Ljava/lang/String;Ljava/lang/String;)V",
        this,
        &[s_cmd, s_uin],
    )?;
    Ok(())
}

fn gc_local_state(vm: &mut QSecVm, wm: JniHandle) {
    let mut guard = vm.emu.ctx_mut();
    let ctx = &mut *guard;
    ctx.jni.gc_local_refs(wm);
    let objects = &ctx.jni.objects;
    ctx.bridge
        .list_objects
        .retain(|h, _| objects.contains_key(h));
    ctx.bridge
        .sign_results
        .retain(|h, _| objects.contains_key(h));
}

pub fn request_token(vm: &mut QSecVm) -> Result<()> {
    let this = vm.unique_instance("com/tencent/mobileqq/sign/QQSecuritySign");
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let res = call_native(
        vm,
        "com/tencent/mobileqq/sign/QQSecuritySign",
        "requestToken",
        "()V",
        this,
        &[],
    );
    gc_local_state(vm, wm);
    res?;
    Ok(())
}

pub fn get_sign(
    vm: &mut QSecVm,
    qua: &str,
    cmd: &str,
    buffer: &[u8],
    seq: i32,
    uin: &str,
) -> Result<SignResult> {
    let this = vm.unique_instance("com/tencent/mobileqq/sign/QQSecuritySign");
    let qsec = vm.unique_instance("com/tencent/mobileqq/qsec/qsecurity/QSec");
    let wm = vm.emu.ctx().jni.current_handle_watermark();

    let j_qua = vm.emu.ctx_mut().jni.new_string(qua);
    let j_cmd = vm.emu.ctx_mut().jni.new_string(cmd);
    let j_buf = vm.emu.ctx_mut().jni.new_byte_array(buffer.to_vec());
    let j_seq = vm
        .emu
        .ctx_mut()
        .jni
        .new_byte_array(seq.to_be_bytes().to_vec());
    let j_uin = vm.emu.ctx_mut().jni.new_string(uin);

    let call_res = call_native(
        vm,
        "com/tencent/mobileqq/sign/QQSecuritySign",
        "getSign",
        "(Lcom/tencent/mobileqq/qsec/qsecurity/QSec;Ljava/lang/String;Ljava/lang/String;[B[BLjava/lang/String;)Lcom/tencent/mobileqq/sign/QQSecuritySign$SignResult;",
        this,
        &[qsec, j_qua, j_cmd, j_buf, j_seq, j_uin],
    );
    let ret_handle = match call_res {
        Ok(h) if h != 0 => h,
        Ok(_) => {
            gc_local_state(vm, wm);
            bail!("QQSecuritySign.getSign returned NULL");
        }
        Err(err) => {
            gc_local_state(vm, wm);
            return Err(err);
        }
    };
    let result = vm.emu.ctx_mut().bridge.sign_results.remove(&ret_handle);
    gc_local_state(vm, wm);
    result.ok_or_else(|| anyhow!("SignResult handle 0x{:x} not populated", ret_handle))
}

/// QQ 9.x getCmdWhiteList (returns native whitelist if registered, or MMKV kO3WhiteCmdListKey)
pub fn get_cmd_whitelist(vm: &mut QSecVm) -> Vec<String> {
    for (class, sig) in [
        (
            "com/tencent/mobileqq/channel/ChannelManager",
            "()Ljava/util/ArrayList;",
        ),
        (
            "com/tencent/mobileqq/sign/QQSecuritySign",
            "()Ljava/util/List;",
        ),
        (
            "com/tencent/mobileqq/sign/QQSecuritySign",
            "()Ljava/util/ArrayList;",
        ),
    ] {
        if vm
            .emu
            .ctx()
            .jni
            .lookup_native(class, "getCmdWhiteList", sig)
            .is_none()
        {
            continue;
        }
        let this = vm.unique_instance(class);
        let wm = vm.emu.ctx().jni.current_handle_watermark();
        let mut out = Vec::new();
        if let Ok(list_h) = call_native(vm, class, "getCmdWhiteList", sig, this, &[])
            && list_h != 0
        {
            let ctx = vm.emu.ctx();
            if let Some(items) = ctx.bridge.list_objects.get(&list_h) {
                out.reserve(items.len());
                for &h in items {
                    if let Some(s) = ctx.jni.get_string(h) {
                        out.push(s.to_string());
                    }
                }
            }
        }
        gc_local_state(vm, wm);
        if !out.is_empty() {
            return out;
        }
    }
    vm.emu
        .ctx()
        .bridge
        .mmkv
        .get("kO3WhiteCmdListKey")
        .map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

pub fn dtn_init_context(vm: &mut QSecVm, ctx: JniHandle) -> Result<()> {
    const DTN: &str = "com/tencent/mobileqq/dt/Dtn";
    const CONTEXT: &str = "(Landroid/content/Context;)V";
    const CONTEXT_AND_PATH: &str = "(Landroid/content/Context;Ljava/lang/String;)V";

    let this = vm.unique_instance(DTN);
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(DTN, "initContext", CONTEXT)
        .is_some()
    {
        call_native(vm, DTN, "initContext", CONTEXT, this, &[ctx])?;
        return Ok(());
    }
    let method = if vm
        .emu
        .ctx()
        .jni
        .lookup_native(DTN, "initNativeContext", CONTEXT_AND_PATH)
        .is_some()
    {
        "initNativeContext"
    } else {
        "initContext"
    };
    let dir = format!(
        "/data/user/0/{}/files/5463306EE50FE3AA",
        vm.env_data().package_name
    );
    let j_dir = vm.emu.ctx_mut().jni.new_string(dir);
    call_native(vm, DTN, method, CONTEXT_AND_PATH, this, &[ctx, j_dir])?;
    Ok(())
}

pub fn dtn_init_log(vm: &mut QSecVm, ctx: JniHandle, logger: JniHandle) -> Result<()> {
    const DTN: &str = "com/tencent/mobileqq/dt/Dtn";
    const CONTEXT_AND_LOGGER: &str =
        "(Landroid/content/Context;Lcom/tencent/mobileqq/fe/IFEKitLog;)V";

    let this = vm.unique_instance(DTN);
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(DTN, "initNativeLog", CONTEXT_AND_LOGGER)
        .is_some()
    {
        call_native(
            vm,
            DTN,
            "initNativeLog",
            CONTEXT_AND_LOGGER,
            this,
            &[ctx, logger],
        )?;
        return Ok(());
    }
    call_native(
        vm,
        DTN,
        "initLog",
        "(Lcom/tencent/mobileqq/fe/IFEKitLog;)V",
        this,
        &[logger],
    )?;
    Ok(())
}

pub fn dtn_init_global_config(vm: &mut QSecVm, uin: &str) -> Result<()> {
    const DTN: &str = "com/tencent/mobileqq/dt/Dtn";
    const SEVEN_STRINGS: &str = "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V";

    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(DTN, "initGlobalConfig", SEVEN_STRINGS)
        .is_none()
    {
        return Ok(());
    }
    let this = vm.unique_instance(DTN);
    let env = vm.env_data();
    let os_brand_model = format!(
        "{}#{}#{}",
        env.device.android_os, env.device.brand, env.device.model
    );
    let qimei36 = vm.emu.ctx().bridge.qimei36.clone();
    let guid = vm.emu.ctx().bridge.guid.clone();

    let j_qua = vm.emu.ctx_mut().jni.new_string(env.qua);
    let j_fe_ver = vm.emu.ctx_mut().jni.new_string(env.fe_version);
    let j_os = vm.emu.ctx_mut().jni.new_string(env.device.android_os);
    let j_os_bm = vm.emu.ctx_mut().jni.new_string(os_brand_model);
    let j_q36 = vm.emu.ctx_mut().jni.new_string(qimei36);
    let j_guid = vm.emu.ctx_mut().jni.new_string(guid);
    let j_uin = vm.emu.ctx_mut().jni.new_string(uin);

    call_native(
        vm,
        DTN,
        "initGlobalConfig",
        SEVEN_STRINGS,
        this,
        &[j_qua, j_fe_ver, j_os, j_os_bm, j_q36, j_guid, j_uin],
    )?;
    Ok(())
}

pub fn dtn_init_finally(vm: &mut QSecVm) -> Result<()> {
    const DTN: &str = "com/tencent/mobileqq/dt/Dtn";
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(DTN, "initfinally", "()V")
        .is_none()
    {
        return Ok(());
    }
    let this = vm.unique_instance(DTN);
    call_native(vm, DTN, "initfinally", "()V", this, &[])?;
    Ok(())
}

pub fn dtn_init_uin(vm: &mut QSecVm, uin: &str) -> Result<()> {
    let this = vm.unique_instance("com/tencent/mobileqq/dt/Dtn");
    let j_uin = vm.emu.ctx_mut().jni.new_string(uin);
    let _ = call_native(
        vm,
        "com/tencent/mobileqq/dt/Dtn",
        "initUin",
        "(Ljava/lang/String;)V",
        this,
        &[j_uin],
    )?;
    Ok(())
}

pub fn qsec_do_something(vm: &mut QSecVm, ctx: JniHandle) -> Result<i32> {
    let this = vm.unique_instance("com/tencent/mobileqq/qsec/qsecurity/QSec");
    let r = call_native(
        vm,
        "com/tencent/mobileqq/qsec/qsecurity/QSec",
        "doSomething",
        "(Landroid/content/Context;I)I",
        this,
        &[ctx, 1],
    )?;
    Ok(r as i32)
}

pub fn qsec_get_est(vm: &mut QSecVm) -> Result<Vec<u8>> {
    let this = vm.unique_instance("com/tencent/mobileqq/qsec/qsecest/QsecEst");
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let ctx = vm
        .emu
        .ctx_mut()
        .jni
        .new_instance("android/content/Context", None);
    let guid = vm.env_data().guid.clone();
    let j_guid = vm.emu.ctx_mut().jni.new_string(guid);
    let j_empty = vm.emu.ctx_mut().jni.new_string("");

    let call_res = call_native(
        vm,
        "com/tencent/mobileqq/qsec/qsecest/QsecEst",
        "d",
        "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)[B",
        this,
        &[ctx, j_guid, j_empty],
    );
    let bytes = call_res
        .as_ref()
        .ok()
        .map(|&ret_h| vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec())
        .unwrap_or_default();
    gc_local_state(vm, wm);
    call_res?;
    vm.emu.ctx_mut().bridge.est_data = Some(bytes.clone());
    Ok(bytes)
}

/// QQ 9.x QSec.getLiteSign (Java delegates to Dandelion.fly -> Dandelion.energy when not native)
pub fn qsec_get_lite_sign(vm: &mut QSecVm, cmd: &str, buffer: &[u8]) -> Result<Vec<u8>> {
    const QSEC: &str = "com/tencent/mobileqq/qsec/qsecurity/QSec";
    const SIG: &str = "(Ljava/lang/String;[B)[B";
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(QSEC, "getLiteSign", SIG)
        .is_some()
    {
        let this = vm.unique_instance(QSEC);
        let wm = vm.emu.ctx().jni.current_handle_watermark();
        let j_cmd = vm.emu.ctx_mut().jni.new_string(cmd);
        let j_buf = vm.emu.ctx_mut().jni.new_byte_array(buffer.to_vec());
        let call_res = call_native(vm, QSEC, "getLiteSign", SIG, this, &[j_cmd, j_buf]);
        let out = call_res
            .as_ref()
            .ok()
            .map(|&ret_h| vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec())
            .unwrap_or_default();
        gc_local_state(vm, wm);
        call_res?;
        return Ok(out);
    }
    dandelion_energy(vm, cmd, buffer)
}

/// QQ 9.x QSec.getXwDebugID (TLV 0x553 / Debug XWID)
pub fn qsec_get_xw_debug_id(vm: &mut QSecVm, data: &str) -> Result<Vec<u8>> {
    let this = vm.unique_instance("com/tencent/mobileqq/qsec/qsecurity/QSec");
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let j_data = vm.emu.ctx_mut().jni.new_string(data);
    let call_res = call_native(
        vm,
        "com/tencent/mobileqq/qsec/qsecurity/QSec",
        "getXwDebugID",
        "(Ljava/lang/String;)[B",
        this,
        &[j_data],
    );
    let out = call_res
        .as_ref()
        .ok()
        .map(|&ret_h| vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec())
        .unwrap_or_default();
    gc_local_state(vm, wm);
    call_res?;
    Ok(out)
}

/// QQ 9.x QSec.getFeKitAttach (falls back to QSec.getXwDebugID when getFeKitAttach is not a native method)
pub fn qsec_get_fekit_attach(
    vm: &mut QSecVm,
    uin: &str,
    cmd: &str,
    sub_cmd: &str,
) -> Result<Vec<u8>> {
    let this = vm.unique_instance("com/tencent/mobileqq/qsec/qsecurity/QSec");
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let ctx = vm
        .emu
        .ctx_mut()
        .jni
        .new_instance("android/content/Context", None);
    let j_uin = vm.emu.ctx_mut().jni.new_string(uin);
    let j_cmd = vm.emu.ctx_mut().jni.new_string(cmd);
    let j_sub = vm.emu.ctx_mut().jni.new_string(sub_cmd);
    let call_res = call_native(
        vm,
        "com/tencent/mobileqq/qsec/qsecurity/QSec",
        "getFeKitAttach",
        "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)[B",
        this,
        &[ctx, j_uin, j_cmd, j_sub],
    );
    let out = call_res
        .as_ref()
        .ok()
        .map(|&ret_h| vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec());
    gc_local_state(vm, wm);
    match out {
        Some(bytes) => Ok(bytes),
        None => {
            // In QQ 9.x Java, QSec.getFeKitAttach(ctx, uin, cmd, subCmd) delegates to getXwDebugID(uin).
            let data = if !uin.is_empty() {
                uin
            } else if sub_cmd.is_empty() {
                cmd
            } else {
                sub_cmd
            };
            qsec_get_xw_debug_id(vm, data)
        }
    }
}

pub fn channel_set_proxy(vm: &mut QSecVm, proxy: JniHandle) -> Result<()> {
    let this = vm.unique_instance("com/tencent/mobileqq/channel/ChannelManager");
    let _ = call_native(
        vm,
        "com/tencent/mobileqq/channel/ChannelManager",
        "setChannelProxy",
        "(Lcom/tencent/mobileqq/channel/ChannelProxy;)V",
        this,
        &[proxy],
    )?;
    Ok(())
}

pub fn channel_on_channel_ready(vm: &mut QSecVm) -> Result<()> {
    const CLASS: &str = "com/tencent/mobileqq/channel/ChannelManager";
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(CLASS, "onChannelReady", "()V")
        .is_none()
    {
        return Ok(());
    }
    let this = vm.unique_instance(CLASS);
    call_native(vm, CLASS, "onChannelReady", "()V", this, &[])?;
    Ok(())
}

pub fn channel_on_msf_connected(vm: &mut QSecVm) -> Result<()> {
    const CLASS: &str = "com/tencent/mobileqq/channel/ChannelManager";
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(CLASS, "onMsfConnected", "()V")
        .is_none()
    {
        return Ok(());
    }
    let this = vm.unique_instance(CLASS);
    call_native(vm, CLASS, "onMsfConnected", "()V", this, &[])?;
    Ok(())
}

pub fn channel_init_report(vm: &mut QSecVm, qua: &str, version: &str) -> Result<()> {
    const CHANNEL_MANAGER: &str = "com/tencent/mobileqq/channel/ChannelManager";
    const NO_ARGS: &str = "()V";
    const SIX_STRINGS: &str = "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V";

    let this = vm.unique_instance(CHANNEL_MANAGER);
    if vm
        .emu
        .ctx()
        .jni
        .lookup_native(CHANNEL_MANAGER, "initReport", NO_ARGS)
        .is_some()
    {
        call_native(vm, CHANNEL_MANAGER, "initReport", NO_ARGS, this, &[])?;
        return Ok(());
    }
    let has_six_args = vm
        .emu
        .ctx()
        .jni
        .lookup_native(CHANNEL_MANAGER, "initReport", SIX_STRINGS)
        .is_some();
    let device = vm.env_data().device;
    let brand_model = format!("{}{}", device.brand, device.model);
    let qimei36 = vm.emu.ctx().bridge.qimei36.clone();
    let guid = vm.emu.ctx().bridge.guid.clone();

    let j_qua = vm.emu.ctx_mut().jni.new_string(qua);
    let j_ver = vm.emu.ctx_mut().jni.new_string(version);
    let j_os = vm.emu.ctx_mut().jni.new_string(device.android_os);
    let j_bm = vm.emu.ctx_mut().jni.new_string(brand_model);
    let j_q36 = vm.emu.ctx_mut().jni.new_string(qimei36);
    let j_guid = vm.emu.ctx_mut().jni.new_string(guid);

    if has_six_args {
        call_native(
            vm,
            CHANNEL_MANAGER,
            "initReport",
            SIX_STRINGS,
            this,
            &[j_qua, j_ver, j_os, j_bm, j_q36, j_guid],
        )?;
        return Ok(());
    }

    let _ = call_native(
        vm,
        CHANNEL_MANAGER,
        "initReport",
        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)V",
        this,
        &[j_qua, j_ver, j_os, j_bm],
    )?;
    Ok(())
}

pub fn channel_on_native_receive(
    vm: &mut QSecVm,
    cmd: &str,
    data: &[u8],
    callback_id: i64,
) -> Result<()> {
    const CLASS: &str = "com/tencent/mobileqq/channel/ChannelManager";
    const WITH_STATUS: &str = "(Ljava/lang/String;[BZIJ)V";
    const RECEIVE: &str = "onNativeReceive";
    let this = vm.unique_instance(CLASS);
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let j_cmd = vm.emu.ctx_mut().jni.new_string(cmd);
    let j_data = vm.emu.ctx_mut().jni.new_byte_array(data.to_vec());
    let res = if vm
        .emu
        .ctx()
        .jni
        .lookup_native(CLASS, RECEIVE, WITH_STATUS)
        .is_some()
    {
        // The Java onReceive overload supplies -1 when no status code was provided.
        call_native(
            vm,
            CLASS,
            RECEIVE,
            WITH_STATUS,
            this,
            &[j_cmd, j_data, 1, u32::MAX.into(), callback_id as u64],
        )
    } else {
        call_native(
            vm,
            CLASS,
            RECEIVE,
            "(Ljava/lang/String;[BZJ)V",
            this,
            &[j_cmd, j_data, 1, callback_id as u64],
        )
    };
    gc_local_state(vm, wm);
    res?;
    Ok(())
}

pub fn dandelion_energy(vm: &mut QSecVm, data: &str, salt: &[u8]) -> Result<Vec<u8>> {
    let this = vm.unique_instance("com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion");
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let j_data = vm.emu.ctx_mut().jni.new_string(data);
    let j_salt = vm.emu.ctx_mut().jni.new_byte_array(salt.to_vec());
    let call_res = call_native(
        vm,
        "com/tencent/mobileqq/qsec/qsecdandelionsdk/Dandelion",
        "energy",
        "(Ljava/lang/Object;Ljava/lang/Object;)[B",
        this,
        &[j_data, j_salt],
    );
    let ret_h = match call_res {
        Ok(h) if h != 0 => h,
        Ok(_) => {
            gc_local_state(vm, wm);
            bail!("Dandelion.energy returned NULL");
        }
        Err(err) => {
            gc_local_state(vm, wm);
            return Err(err);
        }
    };
    let out = vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec();
    gc_local_state(vm, wm);
    Ok(out)
}

pub fn bytedata_get_byte(
    vm: &mut QSecVm,
    uin: &str,
    data: &str,
    salt: &[u8],
    guid: &str,
) -> Result<Vec<u8>> {
    let this = vm.unique_instance("com/tencent/secprotocol/ByteData");
    let wm = vm.emu.ctx().jni.current_handle_watermark();
    let ctx = vm
        .emu
        .ctx_mut()
        .jni
        .new_instance("android/content/Context", None);
    let proc_name = format!("{}:MSF", vm.env_data().package_name);
    let str_items = ["1", "1", uin, data, guid, "0", "", "init", &proc_name];
    let handles: Vec<u64> = str_items
        .iter()
        .map(|s| vm.emu.ctx_mut().jni.new_string(*s))
        .collect();
    let j_arr = vm
        .emu
        .ctx_mut()
        .jni
        .new_object_array("java/lang/String", handles);
    let j_empty = vm.emu.ctx_mut().jni.new_string("");
    let j_uin = vm.emu.ctx_mut().jni.new_string(uin);
    let j_salt = vm.emu.ctx_mut().jni.new_byte_array(salt.to_vec());

    // Try QQ 9.x 2-arg signature first, then legacy 9-arg signature across both package paths.
    let sig_v9 = "(Landroid/content/Context;Ljava/lang/Object;)[B";
    for cls in [
        "com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
        "com/tencent/secprotocol/ByteData",
    ] {
        if let Ok(ret_h) = call_native(vm, cls, "getByte", sig_v9, this, &[ctx, j_salt])
            && ret_h != 0
        {
            let out = vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec();
            gc_local_state(vm, wm);
            return Ok(out);
        }
    }

    let sig = "(Landroid/content/Context;JJJJLjava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)[B";
    for cls in [
        "com/tencent/secprotocol/ByteData",
        "com/tencent/mobileqq/qsec/qsecprotocol/ByteData",
    ] {
        if let Ok(ret_h) = call_native(
            vm,
            cls,
            "getByte",
            sig,
            this,
            &[ctx, 1, 0, 0, 0, j_arr, j_empty, j_uin, j_salt],
        ) && ret_h != 0
        {
            let out = vm.emu.ctx().jni.get_bytes(ret_h).unwrap_or(&[]).to_vec();
            gc_local_state(vm, wm);
            return Ok(out);
        }
    }
    gc_local_state(vm, wm);
    bail!("ByteData.getByte not registered or returned NULL")
}
