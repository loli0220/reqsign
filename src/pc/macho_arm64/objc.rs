use crate::qsec::jni_impl::SsoPacket;
use std::collections::HashMap;
use std::os::raw::c_int;
use std::time::{SystemTime, UNIX_EPOCH};
use unicorn_engine::RegisterARM64;

use super::{HEAP_BASE, HEAP_SIZE, MacEmuCtx, SyntheticObj, UcArm64, random_uuid_v4_upper, reg64};

pub(super) fn alloc_synthetic_for_class(ctx: &mut MacEmuCtx, cls_name: &str) -> u64 {
    match cls_name {
        "NSString" | "NSMutableString" => {
            ctx.alloc_synth_owned(SyntheticObj::String(String::new()))
        }
        "NSData" | "NSMutableData" => ctx.alloc_synth_owned(SyntheticObj::Data(Vec::new())),
        "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet" => {
            ctx.alloc_synth_owned(SyntheticObj::Array(Vec::new()))
        }
        "NSDictionary" | "NSMutableDictionary" => {
            ctx.alloc_synth_owned(SyntheticObj::Dict(HashMap::new()))
        }
        "NSNumber" => ctx.alloc_synth_owned(SyntheticObj::Number(0)),
        "NSDate" => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(1_700_000_000.0);
            ctx.alloc_synth_owned(SyntheticObj::Date(secs))
        }
        "NSUUID" => ctx.alloc_synth_owned(SyntheticObj::Uuid(random_uuid_v4_upper())),
        "NSNull" => ctx.alloc_synth_owned(SyntheticObj::Null),
        other => ctx.intern_singleton(other),
    }
}

pub(super) fn dispatch_objc_msg_send(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    a: [u64; 8],
    tail_call: &mut Option<u64>,
) -> u64 {
    let receiver = a[0];
    let sel = uc.read_cstr(a[1], 256).unwrap_or_default();
    if receiver == 0 {
        return 0;
    }

    // 1. Internal Mach-O ObjC class object (class method call)
    if let Some(info) = ctx.int_classes.get(&receiver).cloned() {
        match sel.as_str() {
            "alloc" | "allocWithZone:" => {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, receiver);
                    ctx.track_internal_objc(inst);
                    return inst;
                }
                return 0;
            }
            "new" => {
                let sz = info.instance_size.max(256);
                if let Some(inst) = ctx.heap.alloc(sz, 16) {
                    let zeros = vec![0u8; sz];
                    let _ = uc.mem_write(inst, &zeros);
                    let _ = uc.write_u64(inst, receiver);
                    ctx.track_internal_objc(inst);
                    if let Some(imp) = ctx.lookup_internal_imp(receiver, "init", false) {
                        let _ = uc.reg_write(reg64::X0, inst);
                        *tail_call = Some(imp);
                        return 0;
                    }
                    return inst;
                }
                return 0;
            }
            "class" | "self" => return receiver,
            _ => {
                if let Some(imp) = ctx.lookup_internal_imp(receiver, &sel, true) {
                    *tail_call = Some(imp);
                    return 0;
                }
                if ctx
                    .unimpl_logged
                    .insert(format!("+[{}.{}]", info.name, sel))
                {
                    log::debug!(target: "pc::macos", "UNIMPL class method +[{} {}]", info.name, sel);
                }
                return 0;
            }
        }
    }

    // 2. Internal Mach-O ObjC instance (heap-allocated with isa pointing to int_classes)
    if receiver >= HEAP_BASE
        && receiver < HEAP_BASE + HEAP_SIZE as u64
        && let Ok(isa) = uc.read_u64(receiver)
        && let Some(info) = ctx.int_classes.get(&isa).cloned()
    {
        if let Some(imp) = ctx.lookup_internal_imp(isa, &sel, false) {
            *tail_call = Some(imp);
            return 0;
        }
        return match sel.as_str() {
            "init" | "self" => receiver,
            "retain" | "copy" => {
                ctx.objc_retain(receiver);
                receiver
            }
            "autorelease" => {
                ctx.objc_autorelease(receiver);
                receiver
            }
            "release" => {
                ctx.objc_release(receiver);
                0
            }
            "dealloc" => 0,
            "class" => isa,
            "respondsToSelector:" => {
                let q = uc.read_cstr(a[2], 256).unwrap_or_default();
                u64::from(ctx.lookup_internal_imp(isa, &q, false).is_some())
            }
            "performSelector:"
            | "performSelector:withObject:"
            | "performSelector:withObject:withObject:" => {
                let q = uc.read_cstr(a[2], 256).unwrap_or_default();
                if let Some(imp) = ctx.lookup_internal_imp(isa, &q, false) {
                    let _ = uc.reg_write(reg64::X0, receiver);
                    let _ = uc.reg_write(reg64::X1, a[2]);
                    let _ = uc.reg_write(reg64::X2, a[3]);
                    let _ = uc.reg_write(reg64::X3, a[4]);
                    *tail_call = Some(imp);
                }
                0
            }
            _ => {
                if ctx
                    .unimpl_logged
                    .insert(format!("-[{}.{}]", info.name, sel))
                {
                    log::debug!(target: "pc::macos", "UNIMPL instance method -[{} {}]", info.name, sel);
                }
                0
            }
        };
    }

    // 3. External Foundation/Cocoa class object
    if let Some(cls_name) = ctx.ext_classes.get(&receiver).cloned() {
        return dispatch_ext_class_method(ctx, uc, &cls_name, &sel, a);
    }

    // 4. Mach-O constant ObjC literals (__cfstring, __objc_intobj, __objc_arrayobj, __objc_dictobj)
    if receiver >= ctx.image_base && receiver < ctx.image_end {
        if let Some(s) = ctx.read_objc_string(uc, receiver) {
            return dispatch_nsstring_method(ctx, uc, receiver, &s, &sel, a);
        }
        if receiver >= ctx.intobj_range.0 && receiver < ctx.intobj_range.1 {
            let n = uc.read_u64(receiver + 16).unwrap_or(0) as i64;
            return match sel.as_str() {
                "intValue"
                | "integerValue"
                | "longLongValue"
                | "unsignedIntegerValue"
                | "unsignedIntValue"
                | "unsignedLongLongValue" => n as u64,
                "boolValue" => u64::from(n != 0),
                "stringValue" => ctx.alloc_synth(SyntheticObj::String(n.to_string())),
                "copy" | "retain" | "autorelease" => receiver,
                _ => 0,
            };
        }
        if receiver >= ctx.arrayobj_range.0 && receiver < ctx.arrayobj_range.1 {
            let count = uc.read_u64(receiver + 8).unwrap_or(0).min(4096) as usize;
            let objs_ptr = uc.read_u64(receiver + 16).unwrap_or(0);
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                items.push(uc.read_u64(objs_ptr + (i as u64) * 8).unwrap_or(0));
            }
            return dispatch_nsarray_method(ctx, uc, receiver, &items, &sel, a);
        }
        if receiver >= ctx.dictobj_range.0 && receiver < ctx.dictobj_range.1 {
            let count = uc.read_u64(receiver + 16).unwrap_or(0).min(4096) as usize;
            let keys_ptr = uc.read_u64(receiver + 24).unwrap_or(0);
            let vals_ptr = uc.read_u64(receiver + 32).unwrap_or(0);
            let mut map = HashMap::new();
            for i in 0..count {
                let k = uc.read_u64(keys_ptr + (i as u64) * 8).unwrap_or(0);
                let v = uc.read_u64(vals_ptr + (i as u64) * 8).unwrap_or(0);
                if let Some(ks) = ctx.read_objc_string(uc, k) {
                    map.insert(ks, v);
                }
            }
            return dispatch_nsdict_method(ctx, uc, receiver, &map, &sel, a);
        }
    }

    // 5. Synthetic Foundation object
    if let Some(obj) = ctx.synth_objs.get(&receiver).cloned() {
        return match obj {
            SyntheticObj::String(s) => dispatch_nsstring_method(ctx, uc, receiver, &s, &sel, a),
            SyntheticObj::Data(d) => dispatch_nsdata_method(ctx, uc, receiver, &d, &sel, a),
            SyntheticObj::Array(arr) => dispatch_nsarray_method(ctx, uc, receiver, &arr, &sel, a),
            SyntheticObj::Dict(map) => dispatch_nsdict_method(ctx, uc, receiver, &map, &sel, a),
            SyntheticObj::Number(n) => match sel.as_str() {
                "intValue"
                | "integerValue"
                | "longLongValue"
                | "unsignedIntegerValue"
                | "unsignedIntValue"
                | "unsignedLongLongValue" => n as u64,
                "boolValue" => u64::from(n != 0),
                "stringValue" => ctx.alloc_synth(SyntheticObj::String(n.to_string())),
                "copy" | "retain" => {
                    ctx.objc_retain(receiver);
                    receiver
                }
                "autorelease" => {
                    ctx.objc_autorelease(receiver);
                    receiver
                }
                "release" => {
                    ctx.objc_release(receiver);
                    0
                }
                "self" => receiver,
                _ => 0,
            },
            SyntheticObj::Date(secs) => match sel.as_str() {
                "timeIntervalSince1970" => {
                    // Return in D0!
                    let _ = uc.reg_write(RegisterARM64::D0 as c_int, secs.to_bits());
                    0
                }
                "copy" | "retain" => {
                    ctx.objc_retain(receiver);
                    receiver
                }
                "autorelease" => {
                    ctx.objc_autorelease(receiver);
                    receiver
                }
                "release" => {
                    ctx.objc_release(receiver);
                    0
                }
                "self" => receiver,
                _ => 0,
            },
            SyntheticObj::Uuid(u) => match sel.as_str() {
                "UUIDString" => ctx.alloc_synth(SyntheticObj::String(u)),
                "init" | "self" => receiver,
                "copy" | "retain" => {
                    ctx.objc_retain(receiver);
                    receiver
                }
                "autorelease" => {
                    ctx.objc_autorelease(receiver);
                    receiver
                }
                "release" => {
                    ctx.objc_release(receiver);
                    0
                }
                _ => 0,
            },
            SyntheticObj::Null => 0,
            SyntheticObj::Singleton(name) => dispatch_singleton_method(ctx, uc, &name, &sel, a),
            SyntheticObj::IosDelegate => dispatch_ios_delegate_method(ctx, uc, &sel, a, tail_call),
        };
    }

    if ctx.unimpl_logged.insert(format!("OBJ:{receiver:#x}:{sel}")) {
        log::debug!(target: "pc::macos", "UNIMPL objc_msgSend({receiver:#x}, {sel:?})");
    }
    0
}

fn dispatch_ext_class_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    cls: &str,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match (cls, sel) {
        (_, "class" | "self") => a[0],
        (_, "alloc" | "allocWithZone:" | "new") => alloc_synthetic_for_class(ctx, cls),
        ("NSData" | "NSMutableData", "dataWithContentsOfFile:" | "dataWithContentsOfURL:") => 0,
        ("NSString" | "NSMutableString", "string" | "stringWithCapacity:") => {
            ctx.alloc_synth(SyntheticObj::String(String::new()))
        }
        ("NSString" | "NSMutableString", "defaultCStringEncoding") => 4, // NSUTF8StringEncoding
        (
            "NSString" | "NSMutableString",
            "stringWithUTF8String:" | "stringWithCString:encoding:",
        ) => {
            let s = uc.read_cstr(a[2], 1024 * 1024).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::String(s))
        }
        ("NSString" | "NSMutableString", "stringWithString:") => {
            let s = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::String(s))
        }
        ("NSString" | "NSMutableString", "stringWithFormat:") => {
            let fmt = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let formatted = format_nsstring(ctx, uc, &fmt, a[3]);
            ctx.alloc_synth(SyntheticObj::String(formatted))
        }
        ("NSData" | "NSMutableData", "data") => ctx.alloc_synth(SyntheticObj::Data(Vec::new())),
        ("NSData" | "NSMutableData", "dataWithBytes:length:" | "dataWithBytesNoCopy:length:") => {
            let len = (a[3] as usize).min(16 * 1024 * 1024);
            let bytes = if a[2] != 0 && len > 0 {
                uc.mem_read_vec(a[2], len).unwrap_or_default()
            } else {
                Vec::new()
            };
            ctx.alloc_synth(SyntheticObj::Data(bytes))
        }
        ("NSData" | "NSMutableData", "dataWithData:") => {
            let bytes = ctx.read_objc_data(uc, a[2]).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::Data(bytes))
        }
        ("NSMutableData", "dataWithCapacity:" | "dataWithLength:") => {
            let len = if sel == "dataWithLength:" {
                (a[2] as usize).min(4 * 1024 * 1024)
            } else {
                0
            };
            ctx.alloc_synth(SyntheticObj::Data(vec![0u8; len]))
        }
        ("NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet", "array" | "set") => {
            ctx.alloc_synth(SyntheticObj::Array(Vec::new()))
        }
        (
            "NSArray" | "NSMutableArray" | "NSSet" | "NSMutableSet",
            "arrayWithObjects:count:" | "setWithObjects:count:",
        ) => {
            let count = (a[3] as usize).min(4096);
            let mut items = Vec::with_capacity(count);
            for i in 0..count {
                items.push(uc.read_u64(a[2] + (i as u64) * 8).unwrap_or(0));
            }
            ctx.alloc_synth(SyntheticObj::Array(items))
        }
        ("NSSet" | "NSMutableSet", "setWithArray:") => {
            if let Some(SyntheticObj::Array(items)) = ctx.synth_objs.get(&a[2]).cloned() {
                ctx.alloc_synth(SyntheticObj::Array(items))
            } else {
                ctx.alloc_synth(SyntheticObj::Array(Vec::new()))
            }
        }
        (
            "NSDictionary" | "NSMutableDictionary",
            "dictionary" | "dictionaryWithCapacity:" | "dictionaryWithObjectsAndKeys:",
        ) => ctx.alloc_synth(SyntheticObj::Dict(HashMap::new())),
        ("NSDictionary" | "NSMutableDictionary", "dictionaryWithObjects:forKeys:count:") => {
            let count = (a[4] as usize).min(4096);
            let mut map = HashMap::new();
            for i in 0..count {
                let v = uc.read_u64(a[2] + (i as u64) * 8).unwrap_or(0);
                let k = uc.read_u64(a[3] + (i as u64) * 8).unwrap_or(0);
                if let Some(ks) = ctx.read_objc_string(uc, k) {
                    map.insert(ks, v);
                }
            }
            ctx.alloc_synth(SyntheticObj::Dict(map))
        }
        (
            "NSNumber",
            "numberWithInt:"
            | "numberWithInteger:"
            | "numberWithLongLong:"
            | "numberWithUnsignedInt:"
            | "numberWithUnsignedInteger:"
            | "numberWithUnsignedLongLong:"
            | "numberWithBool:",
        ) => ctx.alloc_synth(SyntheticObj::Number(a[2] as i64)),
        ("NSNumber", "numberWithDouble:" | "numberWithFloat:") => {
            let bits = uc.reg_read(RegisterARM64::D0 as c_int).unwrap_or(0);
            let f = f64::from_bits(bits);
            ctx.alloc_synth(SyntheticObj::Number(f as i64))
        }
        ("NSDate", "date") => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(1_700_000_000.0);
            ctx.alloc_synth(SyntheticObj::Date(secs))
        }
        ("NSDate", "dateWithTimeIntervalSince1970:") => {
            let bits = uc.reg_read(RegisterARM64::D0 as c_int).unwrap_or(0);
            ctx.alloc_synth(SyntheticObj::Date(f64::from_bits(bits)))
        }
        ("NSCharacterSet", "whitespaceCharacterSet" | "whitespaceAndNewlineCharacterSet") => {
            ctx.intern_singleton("NSCharacterSet")
        }
        ("ASIdentifierManager", "sharedManager") => ctx.intern_singleton("ASIdentifierManager"),
        ("NSTimeZone", "resetSystemTimeZone") => 0,
        ("NSLocale", "preferredLanguages") => {
            let lang = ctx.alloc_synth(SyntheticObj::String("zh-Hans-CN".into()));
            ctx.alloc_synth(SyntheticObj::Array(vec![lang]))
        }
        ("NSJSONSerialization", "isValidJSONObject:") => 1,
        ("NSJSONSerialization", "dataWithJSONObject:options:error:") => {
            ctx.alloc_synth(SyntheticObj::Data(b"{}".to_vec()))
        }
        (
            "NSKeyedArchiver",
            "archivedDataWithRootObject:"
            | "archivedDataWithRootObject:requiringSecureCoding:error:",
        ) => ctx.alloc_synth(SyntheticObj::Data(Vec::new())),
        ("NSBundle", "mainBundle") => ctx.intern_singleton("NSBundle"),
        ("UIDevice", "currentDevice") => ctx.intern_singleton("UIDevice"),
        ("UIScreen", "mainScreen") => ctx.intern_singleton("UIScreen"),
        ("UIApplication", "sharedApplication") => ctx.intern_singleton("UIApplication"),
        ("NSProcessInfo", "processInfo") => ctx.intern_singleton("NSProcessInfo"),
        ("NSFileManager", "defaultManager") => ctx.intern_singleton("NSFileManager"),
        ("NSUserDefaults", "standardUserDefaults") => ctx.intern_singleton("NSUserDefaults"),
        ("NSLocale", "currentLocale" | "autoupdatingCurrentLocale") => {
            ctx.intern_singleton("NSLocale")
        }
        ("NSTimeZone", "localTimeZone" | "systemTimeZone") => ctx.intern_singleton("NSTimeZone"),
        ("NSUUID", "UUID") => ctx.alloc_synth(SyntheticObj::Uuid(random_uuid_v4_upper())),
        ("NSNotificationCenter", "defaultCenter") => ctx.intern_singleton("NSNotificationCenter"),
        ("NSError", "errorWithDomain:code:userInfo:") => ctx.intern_singleton("NSError"),
        ("NSNull", "null") => ctx.alloc_synth_owned(SyntheticObj::Null),
        _ => {
            if ctx.unimpl_logged.insert(format!("+[{cls} {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL ext class method +[{cls} {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsstring_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    s: &str,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "length" => s.len() as u64,
        "lengthOfBytesUsingEncoding:" => s.len() as u64,
        "characterAtIndex:" => s.as_bytes().get(a[2] as usize).copied().unwrap_or(0) as u64,
        "stringByTrimmingCharactersInSet:" => {
            ctx.alloc_synth(SyntheticObj::String(s.trim().to_string()))
        }
        "UTF8String" | "cStringUsingEncoding:" => {
            if let Some(&ptr) = ctx.cstr_cache.get(&handle) {
                return ptr;
            }
            if let Some(ptr) = ctx.heap.alloc(s.len() + 1, 8) {
                let _ = uc.mem_write(ptr, s.as_bytes());
                let _ = uc.mem_write(ptr + s.len() as u64, &[0]);
                ctx.cstr_cache.insert(handle, ptr);
                ptr
            } else {
                0
            }
        }
        "dataUsingEncoding:" => ctx.alloc_synth(SyntheticObj::Data(s.as_bytes().to_vec())),
        "isEqualToString:" | "isEqual:" => {
            let other = ctx.read_objc_string(uc, a[2]);
            u64::from(other.as_deref() == Some(s))
        }
        "initWithUTF8String:" | "initWithCString:encoding:" => {
            let v = uc.read_cstr(a[2], 1024 * 1024).unwrap_or_default();
            ctx.synth_objs.insert(handle, SyntheticObj::String(v));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "initWithBytes:length:encoding:" => {
            let bytes = uc
                .mem_read_vec(a[2], (a[3] as usize).min(1024 * 1024))
                .unwrap_or_default();
            let v = String::from_utf8_lossy(&bytes).into_owned();
            ctx.synth_objs.insert(handle, SyntheticObj::String(v));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "initWithData:encoding:" => {
            let bytes = ctx.read_objc_data(uc, a[2]).unwrap_or_default();
            let v = String::from_utf8_lossy(&bytes).into_owned();
            ctx.synth_objs.insert(handle, SyntheticObj::String(v));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "initWithFormat:arguments:" => {
            let fmt = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.synth_objs.insert(handle, SyntheticObj::String(fmt));
            ctx.invalidate_cstr_cache(handle);
            handle
        }
        "stringByAppendingString:" => {
            let other = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.alloc_synth(SyntheticObj::String(format!("{s}{other}")))
        }
        "appendString:" => {
            let other = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.synth_objs
                .insert(handle, SyntheticObj::String(format!("{s}{other}")));
            ctx.invalidate_cstr_cache(handle);
            0
        }
        "appendFormat:" => {
            let fmt = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let rendered = format_nsstring(ctx, uc, &fmt, a[3]);
            ctx.synth_objs
                .insert(handle, SyntheticObj::String(format!("{s}{rendered}")));
            ctx.invalidate_cstr_cache(handle);
            0
        }
        "stringByReplacingOccurrencesOfString:withString:" => {
            let from = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let to = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            let replaced = if from.is_empty() {
                s.to_string()
            } else {
                s.replace(&from, &to)
            };
            ctx.alloc_synth(SyntheticObj::String(replaced))
        }
        "lowercaseString" => ctx.alloc_synth(SyntheticObj::String(s.to_ascii_lowercase())),
        "uppercaseString" => ctx.alloc_synth(SyntheticObj::String(s.to_ascii_uppercase())),
        "hasPrefix:" => {
            let p = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            u64::from(s.starts_with(&p))
        }
        "hasSuffix:" => {
            let p = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            u64::from(s.ends_with(&p))
        }
        "containsString:" => {
            let p = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            u64::from(s.contains(&p))
        }
        "intValue" | "integerValue" | "longLongValue" => {
            s.trim().parse::<i64>().unwrap_or(0) as u64
        }
        "componentsSeparatedByString:" => {
            let sep = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let parts: Vec<u64> = if sep.is_empty() {
                vec![ctx.alloc_synth(SyntheticObj::String(s.to_string()))]
            } else {
                s.split(&sep)
                    .map(|p| ctx.alloc_synth(SyntheticObj::String(p.to_string())))
                    .collect()
            };
            ctx.alloc_synth(SyntheticObj::Array(parts))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "description" => ctx.alloc_synth(SyntheticObj::String(s.to_string())),
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::String(s.to_string()))
        }
        "isKindOfClass:" => {
            if let Some(cls_name) = ctx.ext_classes.get(&a[2]) {
                u64::from(matches!(
                    cls_name.as_str(),
                    "NSString" | "NSMutableString" | "NSObject"
                ))
            } else {
                0
            }
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSString {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSString {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsdata_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    d: &[u8],
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "length" => d.len() as u64,
        "bytes" | "mutableBytes" => {
            if let Some(&ptr) = ctx.data_cache.get(&handle) {
                return ptr;
            }
            if let Some(ptr) = ctx.heap.alloc(d.len().max(16), 16) {
                if !d.is_empty() {
                    let _ = uc.mem_write(ptr, d);
                }
                ctx.data_cache.insert(handle, ptr);
                ptr
            } else {
                0
            }
        }
        "getBytes:length:" => {
            let n = (a[3] as usize).min(d.len());
            if a[2] != 0 && n > 0 {
                let _ = uc.mem_write(a[2], &d[..n]);
            }
            0
        }
        "appendBytes:length:" => {
            let len = (a[3] as usize).min(16 * 1024 * 1024);
            let mut next = d.to_vec();
            if a[2] != 0
                && len > 0
                && let Ok(extra) = uc.mem_read_vec(a[2], len)
            {
                next.extend_from_slice(&extra);
            }
            ctx.synth_objs.insert(handle, SyntheticObj::Data(next));
            ctx.invalidate_data_cache(handle);
            0
        }
        "appendData:" => {
            let mut next = d.to_vec();
            if let Some(extra) = ctx.read_objc_data(uc, a[2]) {
                next.extend_from_slice(&extra);
            }
            ctx.synth_objs.insert(handle, SyntheticObj::Data(next));
            ctx.invalidate_data_cache(handle);
            0
        }
        "subdataWithRange:" => {
            let loc = a[2] as usize;
            let len = a[3] as usize;
            let end = loc.saturating_add(len).min(d.len());
            let sub = if loc < d.len() {
                d[loc..end].to_vec()
            } else {
                Vec::new()
            };
            ctx.alloc_synth(SyntheticObj::Data(sub))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::Data(d.to_vec()))
        }
        "initWithBytes:length:" => {
            let len = (a[3] as usize).min(16 * 1024 * 1024);
            let bytes = if a[2] != 0 && len > 0 {
                uc.mem_read_vec(a[2], len).unwrap_or_default()
            } else {
                Vec::new()
            };
            ctx.synth_objs.insert(handle, SyntheticObj::Data(bytes));
            ctx.invalidate_data_cache(handle);
            handle
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSData {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSData {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsarray_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    arr: &[u64],
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "count" => arr.len() as u64,
        "objectAtIndex:" | "objectAtIndexedSubscript:" => {
            arr.get(a[2] as usize).copied().unwrap_or(0)
        }
        "firstObject" | "anyObject" => arr.first().copied().unwrap_or(0),
        "lastObject" => arr.last().copied().unwrap_or(0),
        "allObjects" => ctx.alloc_synth(SyntheticObj::Array(arr.to_vec())),
        "addObject:" => {
            ctx.objc_retain(a[2]);
            let mut next = arr.to_vec();
            next.push(a[2]);
            ctx.synth_objs.insert(handle, SyntheticObj::Array(next));
            0
        }
        "addObjectsFromArray:" => {
            if let Some(SyntheticObj::Array(extra)) = ctx.synth_objs.get(&a[2]).cloned() {
                for &item in &extra {
                    ctx.objc_retain(item);
                }
                let mut next = arr.to_vec();
                next.extend_from_slice(&extra);
                ctx.synth_objs.insert(handle, SyntheticObj::Array(next));
            }
            0
        }
        "containsObject:" => {
            if let Some(needle) = ctx.read_objc_string(uc, a[2]) {
                return u64::from(
                    arr.iter()
                        .any(|&h| ctx.read_objc_string(uc, h).as_deref() == Some(needle.as_str())),
                );
            }
            u64::from(arr.contains(&a[2]))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::Array(arr.to_vec()))
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSArray {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSArray {sel}]");
            }
            0
        }
    }
}

fn dispatch_nsdict_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    handle: u64,
    map: &HashMap<String, u64>,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match sel {
        "count" => map.len() as u64,
        "objectForKey:" | "objectForKeyedSubscript:" | "valueForKey:" => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            map.get(&k).copied().unwrap_or(0)
        }
        "setObject:forKey:" | "setValue:forKey:" => {
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            let mut next = map.clone();
            let prev = if a[2] == 0 {
                next.remove(&k)
            } else {
                ctx.objc_retain(a[2]);
                next.insert(k, a[2])
            };
            ctx.synth_objs.insert(handle, SyntheticObj::Dict(next));
            if let Some(old) = prev {
                ctx.objc_release(old);
            }
            0
        }
        "setObject:forKeyedSubscript:" => {
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            let mut next = map.clone();
            ctx.objc_retain(a[2]);
            let prev = next.insert(k, a[2]);
            ctx.synth_objs.insert(handle, SyntheticObj::Dict(next));
            if let Some(old) = prev {
                ctx.objc_release(old);
            }
            0
        }
        "addEntriesFromDictionary:" => {
            if let Some(SyntheticObj::Dict(other)) = ctx.synth_objs.get(&a[2]).cloned() {
                let mut next = map.clone();
                let mut replaced = Vec::new();
                for (k, v) in other {
                    ctx.objc_retain(v);
                    if let Some(old) = next.insert(k, v) {
                        replaced.push(old);
                    }
                }
                ctx.synth_objs.insert(handle, SyntheticObj::Dict(next));
                for old in replaced {
                    ctx.objc_release(old);
                }
            }
            0
        }
        "allKeys" => {
            let keys: Vec<u64> = map
                .keys()
                .map(|k| ctx.alloc_synth(SyntheticObj::String(k.clone())))
                .collect();
            ctx.alloc_synth(SyntheticObj::Array(keys))
        }
        "self" => handle,
        "retain" => {
            ctx.objc_retain(handle);
            handle
        }
        "autorelease" => {
            ctx.objc_autorelease(handle);
            handle
        }
        "release" => {
            ctx.objc_release(handle);
            0
        }
        "copy" | "copyWithZone:" | "mutableCopy" => {
            ctx.alloc_synth_owned(SyntheticObj::Dict(map.clone()))
        }
        _ => {
            if ctx.unimpl_logged.insert(format!("-[NSDictionary {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL -[NSDictionary {sel}]");
            }
            0
        }
    }
}

fn dispatch_singleton_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    name: &str,
    sel: &str,
    a: [u64; 8],
) -> u64 {
    match (name, sel) {
        ("NSBundle", "bundleIdentifier") => {
            let bid = ctx.profile.bundle_id.clone();
            ctx.alloc_synth(SyntheticObj::String(bid))
        }
        ("NSBundle", "bundlePath" | "resourcePath") => {
            let bp = ctx.profile.bundle_path.clone();
            ctx.alloc_synth(SyntheticObj::String(bp))
        }
        ("NSBundle", "executablePath") => {
            let ep = ctx.profile.exec_path.clone();
            ctx.alloc_synth(SyntheticObj::String(ep))
        }
        ("NSBundle", "pathForResource:ofType:") => 0,
        ("NSBundle", "infoDictionary") => {
            let bid = ctx.profile.bundle_id.clone();
            let sv = ctx.profile.short_version.clone();
            let bv = ctx.profile.bundle_version.clone();
            let mut m = HashMap::new();
            m.insert(
                "CFBundleIdentifier".into(),
                ctx.alloc_synth(SyntheticObj::String(bid)),
            );
            m.insert(
                "CFBundleShortVersionString".into(),
                ctx.alloc_synth(SyntheticObj::String(sv)),
            );
            m.insert(
                "CFBundleVersion".into(),
                ctx.alloc_synth(SyntheticObj::String(bv)),
            );
            ctx.alloc_synth(SyntheticObj::Dict(m))
        }
        ("UIDevice", "systemVersion") => {
            let sv = ctx.profile.system_version.clone();
            ctx.alloc_synth(SyntheticObj::String(sv))
        }
        ("UIDevice", "systemName") => {
            let sn = ctx.profile.system_name.clone();
            ctx.alloc_synth(SyntheticObj::String(sn))
        }
        ("UIDevice", "model" | "localizedModel" | "name") => {
            let m = ctx.profile.model.clone();
            ctx.alloc_synth(SyntheticObj::String(m))
        }
        ("UIDevice", "userInterfaceIdiom") => ctx.profile.idiom,
        ("UIDevice", "identifierForVendor") => {
            let idfv = ctx.profile.idfv_uuid.clone();
            ctx.alloc_synth(SyntheticObj::Uuid(idfv))
        }
        ("UIDevice", "batteryLevel") => {
            let _ = uc.reg_write(RegisterARM64::S0 as c_int, 0.85f32.to_bits() as u64);
            0
        }
        ("UIDevice", "batteryState") => 1,
        ("UIDevice", "setBatteryMonitoringEnabled:") => 0,
        ("UIScreen", "bounds") => {
            // CGRect { origin: (0,0), size: (w, h) } returned in D0..D3 on ARM64
            let (w, h) = if ctx.profile.idiom == 1 {
                (1024.0f64, 1366.0f64)
            } else {
                (393.0f64, 852.0f64)
            };
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, 0.0f64.to_bits());
            let _ = uc.reg_write(RegisterARM64::D1 as c_int, 0.0f64.to_bits());
            let _ = uc.reg_write(RegisterARM64::D2 as c_int, w.to_bits());
            let _ = uc.reg_write(RegisterARM64::D3 as c_int, h.to_bits());
            0
        }
        ("UIScreen", "scale") => {
            let s = if ctx.profile.idiom == 1 {
                2.0f64
            } else {
                3.0f64
            };
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, s.to_bits());
            0
        }
        ("UIScreen", "brightness") => {
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, 0.5f64.to_bits());
            0
        }
        ("ASIdentifierManager", "advertisingIdentifier") => {
            // Official iOS returns all-zero IDFA when tracking is disabled.
            ctx.alloc_synth(SyntheticObj::Uuid(
                "00000000-0000-0000-0000-000000000000".into(),
            ))
        }
        ("ASIdentifierManager", "isAdvertisingTrackingEnabled") => 0,
        ("NSProcessInfo", "physicalMemory") => 6u64 * 1024 * 1024 * 1024,
        ("NSLocale", "objectForKey:") => ctx.alloc_synth(SyntheticObj::String("CN".into())),
        ("NSNumberFormatter", "stringFromNumber:") => {
            if let Some(SyntheticObj::Number(n)) = ctx.synth_objs.get(&a[2]).cloned() {
                ctx.alloc_synth(SyntheticObj::String(n.to_string()))
            } else {
                ctx.alloc_synth(SyntheticObj::String("0".into()))
            }
        }
        ("NSFileManager", "attributesOfFileSystemForPath:error:") => {
            let total = ctx.alloc_synth(SyntheticObj::Number(256i64 * 1024 * 1024 * 1024));
            let free = ctx.alloc_synth(SyntheticObj::Number(120i64 * 1024 * 1024 * 1024));
            let nodes = ctx.alloc_synth(SyntheticObj::Number(4_000_000_000));
            let free_nodes = ctx.alloc_synth(SyntheticObj::Number(3_990_000_000));
            let mut map = HashMap::new();
            map.insert("NSFileSystemSize".into(), total);
            map.insert("NSFileSystemFreeSize".into(), free);
            map.insert("NSFileSystemNodes".into(), nodes);
            map.insert("NSFileSystemFreeNodes".into(), free_nodes);
            ctx.alloc_synth(SyntheticObj::Dict(map))
        }
        ("NSProcessInfo", "operatingSystemVersionString") => {
            let s = if ctx.profile.is_ios {
                format!("Version {} (Build 21G93)", ctx.profile.system_version)
            } else {
                "Version 14.5 (Build 23F79)".into()
            };
            ctx.alloc_synth(SyntheticObj::String(s))
        }
        ("NSProcessInfo", "processName") => ctx.alloc_synth(SyntheticObj::String("QQ".into())),
        ("NSProcessInfo", "hostName") => {
            let h = if ctx.profile.is_ios {
                format!("{}.local", ctx.profile.model)
            } else {
                "MacBook-Pro.local".into()
            };
            ctx.alloc_synth(SyntheticObj::String(h))
        }
        ("NSProcessInfo", "systemUptime") => {
            let _ = uc.reg_write(RegisterARM64::D0 as c_int, 86400.0f64.to_bits());
            0
        }
        ("NSUUID", "UUIDString") => ctx.alloc_synth(SyntheticObj::String(random_uuid_v4_upper())),
        ("NSTimeZone", "name") => ctx.alloc_synth(SyntheticObj::String("Asia/Shanghai".into())),
        ("NSTimeZone", "secondsFromGMT") => 28800,
        ("NSLocale", "localeIdentifier") => ctx.alloc_synth(SyntheticObj::String("zh_CN".into())),
        (
            "NSNotificationCenter",
            "addObserver:selector:name:object:" | "addObserverForName:object:queue:usingBlock:",
        ) => 0,
        (
            "NSUserDefaults",
            "dataForKey:" | "objectForKey:" | "stringForKey:" | "dictionaryForKey:",
        ) => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.user_defaults.get(&k).copied().unwrap_or(0)
        }
        ("NSUserDefaults", "boolForKey:" | "integerForKey:") => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            match ctx
                .user_defaults
                .get(&k)
                .and_then(|h| ctx.synth_objs.get(h))
            {
                Some(SyntheticObj::Number(n)) => *n as u64,
                Some(SyntheticObj::String(s)) => s.parse::<i64>().unwrap_or(0) as u64,
                _ => 0,
            }
        }
        ("NSUserDefaults", "initWithSuiteName:") => ctx.intern_singleton("NSUserDefaults"),
        ("NSUserDefaults", "setObject:forKey:") => {
            let val = a[2];
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            if !k.is_empty() {
                let prev = if val == 0 {
                    ctx.user_defaults.remove(&k)
                } else {
                    ctx.objc_retain(val);
                    ctx.user_defaults.insert(k, val)
                };
                if let Some(old) = prev {
                    ctx.objc_release(old);
                }
            }
            1
        }
        ("NSUserDefaults", "setBool:forKey:" | "setInteger:forKey:") => {
            let val = a[2] as i64;
            let k = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            if !k.is_empty() {
                let h = ctx.alloc_synth_owned(SyntheticObj::Number(val));
                if let Some(old) = ctx.user_defaults.insert(k, h) {
                    ctx.objc_release(old);
                }
            }
            1
        }
        ("NSUserDefaults", "removeObjectForKey:") => {
            let k = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            if let Some(old) = ctx.user_defaults.remove(&k) {
                ctx.objc_release(old);
            }
            1
        }
        ("NSUserDefaults", "synchronize") => 1,
        ("NSError", "description" | "localizedDescription") => {
            ctx.alloc_synth(SyntheticObj::String("Error".into()))
        }
        ("NSFileManager", "fileExistsAtPath:" | "fileExistsAtPath:isDirectory:") => 0,
        ("UIApplication", "applicationState") => 0, // UIApplicationStateActive
        _ => {
            if ctx.unimpl_logged.insert(format!("-[{name} {sel}]")) {
                log::debug!(target: "pc::macos", "UNIMPL singleton -[{name} {sel}]");
            }
            0
        }
    }
}

fn dispatch_ios_delegate_method(
    ctx: &mut MacEmuCtx,
    uc: &UcArm64,
    sel: &str,
    a: [u64; 8],
    tail_call: &mut Option<u64>,
) -> u64 {
    match sel {
        "sendMessageWithCmd:data:callbackId:" => {
            let cmd = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let body = ctx.read_objc_data(uc, a[3]).unwrap_or_default();
            let callback_id = a[4] as i64;
            if ctx.debug {
                log::debug!(target: "ios", "channel sendMessage cmd={cmd:?} body={}B callback_id={callback_id}",
                    body.len()
                );
            }
            ctx.pending_callbacks.push(SsoPacket {
                cmd,
                body: crate::crypto::hex::encode_lower(&body),
                callback_id,
            });
            1
        }
        "getIsLogin" => u64::from(!ctx.current_uin.is_empty() && ctx.current_uin != "0"),
        "setStringValue:forKey:" => {
            let val = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            let key = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            ctx.delegate_kv_str.insert(key, val);
            1
        }
        "getStringValueForKey:" => {
            let key = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            if let Some(val) = ctx.delegate_kv_str.get(&key).cloned() {
                ctx.alloc_synth(SyntheticObj::String(val))
            } else {
                0
            }
        }
        "setBytesValue:forKey:" => {
            let val = ctx.read_objc_data(uc, a[2]).unwrap_or_default();
            let key = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            ctx.delegate_kv_bytes.insert(key, val);
            1
        }
        "getBytesValueForKey:" => {
            let key = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            if let Some(val) = ctx.delegate_kv_bytes.get(&key).cloned() {
                ctx.alloc_synth(SyntheticObj::Data(val))
            } else {
                0
            }
        }
        "setDictValueForKey:forKey:" => {
            let key = ctx.read_objc_string(uc, a[3]).unwrap_or_default();
            ctx.objc_retain(a[2]);
            if let Some(old) = ctx.delegate_kv_dict.insert(key, a[2]) {
                ctx.objc_release(old);
            }
            1
        }
        "getDictValueForKey:" => {
            let key = ctx.read_objc_string(uc, a[2]).unwrap_or_default();
            ctx.delegate_kv_dict.get(&key).copied().unwrap_or(0)
        }
        "logHandler" => ctx.ios_log_cb,
        "onCMDWhiteListUpdate" => ctx.ios_cmd_whitelist_cb,
        "updateGuid" => ctx.ios_update_guid_cb,
        "updateQ36" => ctx.ios_update_q36_cb,
        "asyncGetGuid:" => {
            let block = a[2];
            if block != 0 {
                let invoke = uc.read_u64(block + 16).unwrap_or(0);
                if invoke != 0 {
                    let guid_str = ctx.alloc_synth(SyntheticObj::String(ctx.current_guid.clone()));
                    let _ = uc.reg_write(reg64::X0, block);
                    let _ = uc.reg_write(reg64::X1, guid_str);
                    *tail_call = Some(invoke);
                }
            }
            0
        }
        "isNetworkReachable" => 1,
        "networkStatus" => 1,
        "getSelfUin" => ctx.alloc_synth(SyntheticObj::String(ctx.current_uin.clone())),
        "continuousCrashCount" => 0,
        "respondsToSelector:" => {
            let q = uc.read_cstr(a[2], 256).unwrap_or_default();
            u64::from(matches!(
                q.as_str(),
                "sendMessageWithCmd:data:callbackId:"
                    | "getIsLogin"
                    | "setStringValue:forKey:"
                    | "getStringValueForKey:"
                    | "setBytesValue:forKey:"
                    | "getBytesValueForKey:"
                    | "setDictValueForKey:forKey:"
                    | "getDictValueForKey:"
                    | "logHandler"
                    | "onCMDWhiteListUpdate"
                    | "updateGuid"
                    | "asyncGetGuid:"
                    | "updateQ36"
                    | "continuousCrashCount"
                    | "isNetworkReachable"
                    | "networkStatus"
                    | "getSelfUin"
            ))
        }
        "retain" | "autorelease" | "self" => a[0],
        "release" => 0,
        _ => {
            if ctx.debug && ctx.unimpl_logged.insert(format!("-[IosDelegate {sel}]")) {
                log::debug!(target: "ios", "UNIMPL delegate method {sel}");
            }
            0
        }
    }
}

fn format_nsstring(ctx: &MacEmuCtx, uc: &UcArm64, fmt: &str, arg0: u64) -> String {
    if fmt == "%@" {
        return ctx.read_objc_string(uc, arg0).unwrap_or_default();
    }
    if fmt.contains("%@") {
        let s = ctx.read_objc_string(uc, arg0).unwrap_or_default();
        return fmt.replacen("%@", &s, 1);
    }
    fmt.to_string()
}
