use std::collections::{HashMap, HashSet};
use std::ffi::c_int;

use anyhow::Result;

use crate::emu::dynarmic::{Dynarmic, reg};
use crate::emu::elf::ArmAbi;

pub(crate) trait JniCallFrame {
    fn abi(&self) -> ArmAbi {
        ArmAbi::Arm64
    }

    fn reg_read_u64(&self, register: c_int) -> Result<u64>;
    fn reg_write_u64(&self, register: c_int, value: u64) -> Result<()>;
    fn mem_read(&self, address: u64, bytes: &mut [u8]) -> Result<()>;
    fn mem_write(&self, address: u64, bytes: &[u8]) -> Result<()>;
    fn read_c_string(&self, address: u64) -> Result<String>;
    fn emu_stop(&self) -> Result<()>;

    fn argument(&self, index: usize) -> Result<u64> {
        if self.abi() == ArmAbi::Arm32 && index >= 4 {
            let sp = self.reg_read_u64(reg::SP)?;
            self.read_word(sp + (index as u64 - 4) * 4)
        } else {
            self.reg_read_u64(reg::x(index))
        }
    }

    fn read_word(&self, address: u64) -> Result<u64> {
        match self.abi() {
            ArmAbi::Arm32 => self.read_u32(address).map(u64::from),
            ArmAbi::Arm64 => self.read_u64(address),
        }
    }

    fn write_word(&self, address: u64, value: u64) -> Result<()> {
        match self.abi() {
            ArmAbi::Arm32 => self.write_u32(address, value as u32),
            ArmAbi::Arm64 => self.write_u64(address, value),
        }
    }

    fn read_u32(&self, address: u64) -> Result<u32> {
        let mut bytes = [0; 4];
        self.mem_read(address, &mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn read_u64(&self, address: u64) -> Result<u64> {
        let mut bytes = [0; 8];
        self.mem_read(address, &mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn write_u32(&self, address: u64, value: u32) -> Result<()> {
        self.mem_write(address, &value.to_le_bytes())
    }

    fn write_u64(&self, address: u64, value: u64) -> Result<()> {
        self.mem_write(address, &value.to_le_bytes())
    }

    fn mem_read_vec(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        self.mem_read(address, &mut bytes)?;
        Ok(bytes)
    }
}

impl JniCallFrame for Dynarmic {
    fn abi(&self) -> ArmAbi {
        Dynarmic::abi(self)
    }

    fn reg_read_u64(&self, register: c_int) -> Result<u64> {
        Dynarmic::reg_read_u64(self, register)
    }

    fn reg_write_u64(&self, register: c_int, value: u64) -> Result<()> {
        Dynarmic::reg_write_u64(self, register, value)
    }

    fn mem_read(&self, address: u64, bytes: &mut [u8]) -> Result<()> {
        Dynarmic::mem_read(self, address, bytes)
    }

    fn mem_write(&self, address: u64, bytes: &[u8]) -> Result<()> {
        Dynarmic::mem_write(self, address, bytes)
    }

    fn read_c_string(&self, address: u64) -> Result<String> {
        Dynarmic::read_c_string(self, address)
    }

    fn emu_stop(&self) -> Result<()> {
        Dynarmic::emu_stop(self)
    }
}

pub const JNI_OK: i64 = 0;
pub const JNI_VERSION_1_6: i64 = 0x0001_0006;
pub const JNI_COMMIT: i32 = 1;
pub const JNI_ABORT: i32 = 2;

pub type JniHandle = u64;

#[derive(Debug, Clone)]
pub enum JniValue {
    Null,
    Void,
    Bool(bool),
    Byte(i8),
    Char(u16),
    Short(i16),
    Int(i32),
    Long(i64),
    Float(f32),
    Double(f64),
    Object(JniHandle),
}

impl JniValue {
    pub fn as_u64(&self) -> u64 {
        match *self {
            JniValue::Null | JniValue::Void => 0,
            JniValue::Bool(b) => b as u64,
            JniValue::Byte(v) => v as i64 as u64,
            JniValue::Char(v) => v as u64,
            JniValue::Short(v) => v as i64 as u64,
            JniValue::Int(v) => v as i64 as u64,
            JniValue::Long(v) => v as u64,
            JniValue::Float(v) => v.to_bits() as u64,
            JniValue::Double(v) => v.to_bits(),
            JniValue::Object(h) => h,
        }
    }

    pub fn as_int(&self) -> i32 {
        match *self {
            JniValue::Int(v) => v,
            JniValue::Bool(b) => b as i32,
            JniValue::Byte(v) => v as i32,
            JniValue::Short(v) => v as i32,
            JniValue::Char(v) => v as i32,
            JniValue::Long(v) => v as i32,
            _ => 0,
        }
    }

    pub fn as_long(&self) -> i64 {
        match *self {
            JniValue::Long(v) => v,
            JniValue::Int(v) => v as i64,
            JniValue::Object(h) => h as i64,
            _ => 0,
        }
    }

    pub fn as_handle(&self) -> JniHandle {
        match *self {
            JniValue::Object(h) => h,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone)]
pub enum DvmObject {
    Class {
        name: String,
    },
    String(String),
    ByteArray(Vec<u8>),
    IntArray(Vec<i32>),
    LongArray(Vec<i64>),
    ObjectArray {
        elem_class: String,
        elements: Vec<JniHandle>,
    },
    Instance {
        class_name: String,
        fields: HashMap<String, JniValue>,
        /// Optional tag string (e.g., File path, ClassLoader, Intent action, Exception msg)
        tag: Option<String>,
    },
}

impl DvmObject {
    pub fn class_name(&self) -> &str {
        match self {
            DvmObject::Class { name } => name,
            DvmObject::String(_) => "java/lang/String",
            DvmObject::ByteArray(_) => "[B",
            DvmObject::IntArray(_) => "[I",
            DvmObject::LongArray(_) => "[J",
            DvmObject::ObjectArray { elem_class, .. } => elem_class,
            DvmObject::Instance { class_name, .. } => class_name,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MethodId {
    pub class_name: String,
    pub name: String,
    pub sig: String,
}

#[derive(Debug, Clone)]
pub struct FieldId {
    pub class_name: String,
    pub name: String,
    pub sig: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JniType {
    Bool,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    Object,
}

/// Parse JNI method parameter descriptor "(...)" into parameter types
pub fn parse_method_params(sig: &str) -> Vec<JniType> {
    let mut out = Vec::new();
    let bytes = sig.as_bytes();
    let mut i = 0;
    if bytes.first() == Some(&b'(') {
        i = 1;
    }
    while i < bytes.len() && bytes[i] != b')' {
        match bytes[i] {
            b'Z' => {
                out.push(JniType::Bool);
                i += 1;
            }
            b'B' => {
                out.push(JniType::Byte);
                i += 1;
            }
            b'C' => {
                out.push(JniType::Char);
                i += 1;
            }
            b'S' => {
                out.push(JniType::Short);
                i += 1;
            }
            b'I' => {
                out.push(JniType::Int);
                i += 1;
            }
            b'J' => {
                out.push(JniType::Long);
                i += 1;
            }
            b'F' => {
                out.push(JniType::Float);
                i += 1;
            }
            b'D' => {
                out.push(JniType::Double);
                i += 1;
            }
            b'L' => {
                out.push(JniType::Object);
                while i < bytes.len() && bytes[i] != b';' {
                    i += 1;
                }
                i += 1;
            }
            b'[' => {
                out.push(JniType::Object);
                while i < bytes.len() && bytes[i] == b'[' {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'L' {
                    while i < bytes.len() && bytes[i] != b';' {
                        i += 1;
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

pub enum CallStyle {
    /// Direct variadic args starting at general-purpose register `first_gpr` (3 for normal, 4 for nonvirtual)
    Variadic { first_gpr: usize },
    /// Guest `va_list` argument at the given argument index.
    VaList { reg_idx: usize },
    /// Pointer to `jvalue*` array in register `reg_idx`
    JValueArray { reg_idx: usize },
}

fn read_jni_args(uc: &impl JniCallFrame, sig: &str, style: CallStyle) -> Vec<JniValue> {
    let params = parse_method_params(sig);
    if uc.abi() == ArmAbi::Arm32 && !matches!(style, CallStyle::JValueArray { .. }) {
        return read_arm32_jni_args(uc, params, style);
    }
    let mut vals = Vec::with_capacity(params.len());

    match style {
        CallStyle::Variadic { first_gpr } => {
            let mut gpr = first_gpr;
            let mut fpr = 0usize;
            let mut sp = uc.reg_read_u64(reg::SP).unwrap_or(0);
            for ty in params {
                let raw = match ty {
                    JniType::Float | JniType::Double => {
                        if fpr < 8 {
                            let v = uc.reg_read_u64(reg::d(fpr)).unwrap_or(0);
                            fpr += 1;
                            v
                        } else {
                            let v = uc.read_u64(sp).unwrap_or(0);
                            sp += 8;
                            v
                        }
                    }
                    _ => {
                        if gpr < 8 {
                            let v = uc.reg_read_u64(reg::x(gpr)).unwrap_or(0);
                            gpr += 1;
                            v
                        } else {
                            let v = uc.read_u64(sp).unwrap_or(0);
                            sp += 8;
                            v
                        }
                    }
                };
                vals.push(raw_to_jni_val(ty, raw));
            }
        }
        CallStyle::VaList { reg_idx } => {
            let va_ptr = uc.reg_read_u64(reg::x(reg_idx)).unwrap_or(0);
            if va_ptr == 0 {
                return vals;
            }
            let mut stack = uc.read_u64(va_ptr).unwrap_or(0);
            let gr_top = uc.read_u64(va_ptr + 8).unwrap_or(0);
            let vr_top = uc.read_u64(va_ptr + 16).unwrap_or(0);
            let mut gr_offs = uc.read_u32(va_ptr + 24).unwrap_or(0) as i32;
            let mut vr_offs = uc.read_u32(va_ptr + 28).unwrap_or(0) as i32;

            for ty in params {
                let raw = match ty {
                    JniType::Float | JniType::Double => {
                        if vr_offs < 0 {
                            let addr = vr_top.wrapping_add(vr_offs as i64 as u64);
                            vr_offs += 16;
                            uc.read_u64(addr).unwrap_or(0)
                        } else {
                            let v = uc.read_u64(stack).unwrap_or(0);
                            stack += 8;
                            v
                        }
                    }
                    _ => {
                        if gr_offs < 0 {
                            let addr = gr_top.wrapping_add(gr_offs as i64 as u64);
                            gr_offs += 8;
                            uc.read_u64(addr).unwrap_or(0)
                        } else {
                            let v = uc.read_u64(stack).unwrap_or(0);
                            stack += 8;
                            v
                        }
                    }
                };
                vals.push(raw_to_jni_val(ty, raw));
            }
            // Write back updated va_list state (per AAPCS64)
            let _ = uc.write_u64(va_ptr, stack);
            let _ = uc.write_u32(va_ptr + 24, gr_offs as u32);
            let _ = uc.write_u32(va_ptr + 28, vr_offs as u32);
        }
        CallStyle::JValueArray { reg_idx } => {
            let arr_ptr = uc.argument(reg_idx).unwrap_or(0);
            if arr_ptr == 0 {
                return vals;
            }
            for (idx, ty) in params.into_iter().enumerate() {
                let raw = uc.read_u64(arr_ptr + (idx as u64) * 8).unwrap_or(0);
                vals.push(raw_to_jni_val(ty, raw));
            }
        }
    }

    vals
}

fn read_arm32_jni_args(
    uc: &impl JniCallFrame,
    params: Vec<JniType>,
    style: CallStyle,
) -> Vec<JniValue> {
    let (mut slot, mut va_list) = match style {
        CallStyle::Variadic { first_gpr } => (first_gpr, None),
        CallStyle::VaList { reg_idx } => (0, Some(uc.argument(reg_idx).unwrap_or(0))),
        CallStyle::JValueArray { .. } => unreachable!(),
    };
    if va_list == Some(0) {
        return Vec::new();
    }
    params
        .into_iter()
        .map(|ty| {
            let wide = matches!(ty, JniType::Long | JniType::Double | JniType::Float);
            let raw = if let Some(address) = va_list.as_mut() {
                if wide {
                    *address = address.next_multiple_of(8);
                    let value = uc.read_u64(*address).unwrap_or(0);
                    *address += 8;
                    value
                } else {
                    let value = uc.read_word(*address).unwrap_or(0);
                    *address += 4;
                    value
                }
            } else if wide {
                slot = slot.next_multiple_of(2);
                let lo = uc.argument(slot).unwrap_or(0);
                let hi = uc.argument(slot + 1).unwrap_or(0);
                slot += 2;
                (hi << 32) | lo
            } else {
                let value = uc.argument(slot).unwrap_or(0);
                slot += 1;
                value
            };
            if matches!(ty, JniType::Float) {
                JniValue::Float(f64::from_bits(raw) as f32)
            } else {
                raw_to_jni_val(ty, raw)
            }
        })
        .collect()
}

fn jni_field_argument(uc: &impl JniCallFrame, wide: bool) -> u64 {
    if uc.abi() == ArmAbi::Arm64 {
        uc.reg_read_u64(reg::D0).unwrap_or(0)
    } else if wide {
        (uc.argument(5).unwrap_or(0) << 32) | uc.argument(4).unwrap_or(0)
    } else {
        uc.argument(3).unwrap_or(0)
    }
}

fn raw_to_jni_val(ty: JniType, raw: u64) -> JniValue {
    match ty {
        JniType::Bool => JniValue::Bool((raw & 0xFF) != 0),
        JniType::Byte => JniValue::Byte(raw as i8),
        JniType::Char => JniValue::Char(raw as u16),
        JniType::Short => JniValue::Short(raw as i16),
        JniType::Int => JniValue::Int(raw as i32),
        JniType::Long => JniValue::Long(raw as i64),
        // In C varargs, float is promoted to double; in jvalue it's raw f32 bits,
        // so preserve raw bits safely.
        JniType::Float => JniValue::Float(f32::from_bits(raw as u32)),
        JniType::Double => JniValue::Double(f64::from_bits(raw)),
        JniType::Object => {
            if raw == 0 {
                JniValue::Null
            } else {
                JniValue::Object(raw)
            }
        }
    }
}

/// Callback trait implemented by QSecJni to handle QQ/Android Java methods & fields
pub trait JniBridge {
    fn find_class(&mut self, jni: &mut JniState, name: &str) -> Option<JniHandle>;
    fn accept_method(&self, class_name: &str, name: &str, sig: &str, is_static: bool) -> bool;
    fn new_object(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        sig: &str,
        args: &[JniValue],
    ) -> JniHandle;
    fn call_method(
        &mut self,
        jni: &mut JniState,
        obj: JniHandle,
        class_name: &str,
        name: &str,
        sig: &str,
        args: &[JniValue],
    ) -> JniValue;
    fn call_static_method(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        name: &str,
        sig: &str,
        args: &[JniValue],
    ) -> JniValue;
    fn get_field(
        &mut self,
        jni: &mut JniState,
        obj: JniHandle,
        class_name: &str,
        name: &str,
        sig: &str,
    ) -> JniValue;
    fn set_field(
        &mut self,
        jni: &mut JniState,
        obj: JniHandle,
        class_name: &str,
        name: &str,
        sig: &str,
        val: JniValue,
    );
    fn get_static_field(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        name: &str,
        sig: &str,
    ) -> JniValue;
    fn set_static_field(
        &mut self,
        jni: &mut JniState,
        class_name: &str,
        name: &str,
        sig: &str,
        val: JniValue,
    );
}

pub(crate) struct JniContext<B> {
    pub jni: JniState,
    pub bridge: B,
}

pub struct JniState {
    pub javavm_ptr: u64,
    pub jnienv_ptr: u64,
    next_handle: JniHandle,
    next_mid: u64,
    next_fid: u64,
    pub objects: HashMap<JniHandle, DvmObject>,
    pub global_refs: HashSet<JniHandle>,
    deleted_globals: HashSet<JniHandle>,
    pub class_handles: HashMap<String, JniHandle>,
    pub methods: HashMap<u64, MethodId>,
    pub method_cache: HashMap<(String, String, String, bool), u64>,
    pub fields: HashMap<u64, FieldId>,
    pub field_cache: HashMap<(String, String, String, bool), u64>,
    /// Registered native methods: (class name, method name, signature) -> guest function pointer.
    pub natives: HashMap<(String, String, String), u64>,
    /// Pending Java exception object handle (0 = none)
    pending_exception: JniHandle,
    current_thread: u32,
    thread_exceptions: HashMap<u32, JniHandle>,
    local_ref_threads: HashMap<JniHandle, u32>,
    /// Guest heap cursor for temporary JNI buffers (GetStringUTFChars, GetByteArrayElements, etc.)
    pub jni_heap_base: u64,
    pub jni_heap_cursor: u64,
    pub jni_heap_end: u64,
    /// Active pinned byte arrays: guest_ptr -> object_handle
    pub pinned_arrays: HashMap<u64, JniHandle>,
    pub debug: bool,
}

impl JniState {
    pub fn new(
        javavm_ptr: u64,
        jnienv_ptr: u64,
        jni_heap_base: u64,
        jni_heap_size: u64,
        debug: bool,
    ) -> Self {
        Self {
            javavm_ptr,
            jnienv_ptr,
            next_handle: 0x1000,
            next_mid: 0x10000,
            next_fid: 0x20000,
            objects: HashMap::new(),
            global_refs: HashSet::new(),
            deleted_globals: HashSet::new(),
            class_handles: HashMap::new(),
            methods: HashMap::new(),
            method_cache: HashMap::new(),
            fields: HashMap::new(),
            field_cache: HashMap::new(),
            natives: HashMap::new(),
            pending_exception: 0,
            current_thread: 0,
            thread_exceptions: HashMap::new(),
            local_ref_threads: HashMap::new(),
            jni_heap_base,
            jni_heap_cursor: jni_heap_base,
            jni_heap_end: jni_heap_base + jni_heap_size,
            pinned_arrays: HashMap::new(),
            debug,
        }
    }

    pub fn alloc_jni_mem(&mut self, size: usize) -> u64 {
        let aligned = ((size + 15) & !15).max(16) as u64;
        if self.jni_heap_cursor + aligned > self.jni_heap_end {
            // Wrap around scratch arena (all short-lived JNI buffers)
            self.jni_heap_cursor = self.jni_heap_base;
        }
        let ptr = self.jni_heap_cursor;
        self.jni_heap_cursor += aligned;
        ptr
    }

    pub fn insert_object(&mut self, obj: DvmObject) -> JniHandle {
        let h = self.next_handle;
        self.next_handle += 4;
        self.objects.insert(h, obj);
        if self.current_thread != 0 {
            self.local_ref_threads.insert(h, self.current_thread);
        }
        h
    }

    pub fn current_handle_watermark(&self) -> JniHandle {
        self.next_handle
    }

    pub fn mark_global(&mut self, h: JniHandle) {
        if h != 0 {
            self.deleted_globals.remove(&h);
            self.global_refs.insert(h);
        }
    }

    /// Reclaim any temporary local JNI objects created since `watermark` (and any global refs
    /// deleted via `DeleteGlobalRef`) that are no longer promoted or owned by live worker threads.
    pub fn gc_local_refs(&mut self, watermark: JniHandle) {
        let deleted = std::mem::take(&mut self.deleted_globals);
        self.objects.retain(|&h, obj| {
            if matches!(obj, DvmObject::Class { .. }) {
                return true;
            }
            if self.global_refs.contains(&h) || self.local_ref_threads.contains_key(&h) {
                return true;
            }
            h < watermark && !deleted.contains(&h)
        });
        self.pinned_arrays
            .retain(|_, handle| self.objects.contains_key(handle));
    }

    pub(crate) fn select_thread(&mut self, thread: u32) {
        if self.current_thread == thread {
            return;
        }
        if self.pending_exception != 0 {
            self.thread_exceptions
                .insert(self.current_thread, self.pending_exception);
        }
        self.current_thread = thread;
        self.pending_exception = self.thread_exceptions.remove(&thread).unwrap_or(0);
    }

    pub(crate) fn release_thread_refs(&mut self, thread: u32) {
        self.thread_exceptions.remove(&thread);
        self.local_ref_threads.retain(|handle, owner| {
            if *owner != thread {
                return true;
            }
            if !self.global_refs.contains(handle) {
                self.objects.remove(handle);
            }
            false
        });
        self.pinned_arrays
            .retain(|_, handle| self.objects.contains_key(handle));
    }

    pub fn get_or_create_class(&mut self, name: &str) -> JniHandle {
        let normalized = name.replace('.', "/");
        if let Some(&h) = self.class_handles.get(&normalized) {
            return h;
        }
        let h = self.insert_object(DvmObject::Class {
            name: normalized.clone(),
        });
        self.global_refs.insert(h);
        self.class_handles.insert(normalized, h);
        h
    }

    pub fn new_string(&mut self, s: impl Into<String>) -> JniHandle {
        self.insert_object(DvmObject::String(s.into()))
    }

    pub fn new_byte_array(&mut self, bytes: Vec<u8>) -> JniHandle {
        self.insert_object(DvmObject::ByteArray(bytes))
    }

    pub fn new_instance(&mut self, class_name: &str, tag: Option<String>) -> JniHandle {
        self.insert_object(DvmObject::Instance {
            class_name: class_name.replace('.', "/"),
            fields: HashMap::new(),
            tag,
        })
    }

    pub fn new_object_array(&mut self, elem_class: &str, elements: Vec<JniHandle>) -> JniHandle {
        self.insert_object(DvmObject::ObjectArray {
            elem_class: elem_class.to_string(),
            elements,
        })
    }

    pub fn get_string(&self, h: JniHandle) -> Option<&str> {
        match self.objects.get(&h) {
            Some(DvmObject::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get_bytes(&self, h: JniHandle) -> Option<&[u8]> {
        match self.objects.get(&h) {
            Some(DvmObject::ByteArray(b)) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn get_class_name(&self, h: JniHandle) -> String {
        self.objects
            .get(&h)
            .map(|o| o.class_name().to_string())
            .unwrap_or_else(|| "java/lang/Object".to_string())
    }

    pub fn throw_exception(&mut self, class_name: &str, msg: &str) {
        let ex = self.new_instance(class_name, Some(msg.to_string()));
        self.pending_exception = ex;
    }

    pub fn lookup_native(&self, class_name: &str, method_name: &str, sig: &str) -> Option<u64> {
        let norm = class_name.replace('.', "/");
        self.natives
            .get(&(norm, method_name.to_string(), sig.to_string()))
            .copied()
    }

    /// Dispatch a JavaVM (JNIInvokeInterface) call by table index (0..8)
    pub(crate) fn handle_javavm_call(&mut self, uc: &impl JniCallFrame, idx: u16) {
        let a1 = uc.reg_read_u64(reg::X1).unwrap_or(0);
        let ret: i64 = match idx {
            // DestroyJavaVM
            3 => JNI_OK,
            // AttachCurrentThread(vm, p_env, thr_args)
            4 | 7 => {
                if a1 != 0 {
                    let _ = uc.write_word(a1, self.jnienv_ptr);
                }
                JNI_OK
            }
            // DetachCurrentThread
            5 => {
                if self.current_thread != 0 {
                    self.release_thread_refs(self.current_thread);
                    self.pending_exception = 0;
                }
                JNI_OK
            }
            // GetEnv(vm, p_env, version)
            6 => {
                if a1 != 0 {
                    let _ = uc.write_word(a1, self.jnienv_ptr);
                }
                JNI_OK
            }
            _ => JNI_OK,
        };
        let _ = uc.reg_write_u64(reg::X0, ret as u64);
    }

    /// Dispatch a JNIEnv (JNINativeInterface) call by table index (0..233)
    pub(crate) fn handle_jnienv_call<B: JniBridge>(
        &mut self,
        uc: &impl JniCallFrame,
        idx: u16,
        bridge: &mut B,
    ) {
        let a1 = uc.reg_read_u64(reg::X1).unwrap_or(0);
        let a2 = uc.reg_read_u64(reg::X2).unwrap_or(0);
        let a3 = uc.reg_read_u64(reg::X3).unwrap_or(0);
        let a4 = uc.argument(4).unwrap_or(0);

        let ret: u64 = match idx {
            // 4: GetVersion
            4 => JNI_VERSION_1_6 as u64,
            // 6: FindClass(env, name)
            6 => {
                let name = uc.read_c_string(a1).unwrap_or_default();
                let res = bridge.find_class(self, &name).unwrap_or(0);
                if self.debug {
                    log::debug!(target: "jni", "FindClass({:?}) = 0x{:x}", name, res);
                }
                res
            }
            // 10: GetSuperclass
            10 => self.get_or_create_class("java/lang/Object"),
            // 11: IsAssignableFrom
            11 => 1,
            // 13: Throw(env, obj)
            13 => {
                self.pending_exception = a1;
                0
            }
            // 14: ThrowNew(env, clazz, msg)
            14 => {
                let cls = self.get_class_name(a1);
                let msg = uc.read_c_string(a2).unwrap_or_default();
                self.throw_exception(&cls, &msg);
                0
            }
            // 15: ExceptionOccurred
            15 => self.pending_exception,
            // 16: ExceptionDescribe
            16 => 0,
            // 17: ExceptionClear
            17 => {
                self.pending_exception = 0;
                0
            }
            // 18: FatalError
            18 => {
                let msg = uc.read_c_string(a1).unwrap_or_default();
                log::error!(target: "jni", "Guest FatalError message={msg:?}");
                let _ = uc.emu_stop();
                0
            }
            // 19: PushLocalFrame
            19 => 0,
            // 20: PopLocalFrame
            20 => a1,
            // 21: NewGlobalRef / 226: NewWeakGlobalRef
            21 | 226 => {
                if a1 != 0 {
                    self.deleted_globals.remove(&a1);
                    self.global_refs.insert(a1);
                }
                a1
            }
            // 25: NewLocalRef
            25 => a1,
            // 22: DeleteGlobalRef / 227: DeleteWeakGlobalRef
            22 | 227 => {
                if self.global_refs.remove(&a1) {
                    self.deleted_globals.insert(a1);
                }
                0
            }
            // 23: DeleteLocalRef
            23 => {
                if a1 != 0
                    && !self.global_refs.contains(&a1)
                    && !matches!(self.objects.get(&a1), Some(DvmObject::Class { .. }))
                {
                    self.objects.remove(&a1);
                    self.local_ref_threads.remove(&a1);
                }
                0
            }
            // 24: IsSameObject
            24 => u64::from(a1 == a2),
            // 26: EnsureLocalCapacity
            26 => 0,
            // 27: AllocObject(env, clazz)
            27 => {
                let cls = self.get_class_name(a1);
                self.new_instance(&cls, None)
            }
            // 28: NewObject / 29: NewObjectV / 30: NewObjectA
            28..=30 => {
                let cls = self.get_class_name(a1);
                let sig = self
                    .methods
                    .get(&a2)
                    .map(|m| m.sig.clone())
                    .unwrap_or_else(|| "()V".to_string());
                let style = match idx {
                    28 => CallStyle::Variadic { first_gpr: 3 },
                    29 => CallStyle::VaList { reg_idx: 3 },
                    _ => CallStyle::JValueArray { reg_idx: 3 },
                };
                let args = read_jni_args(uc, &sig, style);
                if self.debug {
                    log::debug!(target: "jni", "NewObject({}->{})", cls, sig);
                }
                bridge.new_object(self, &cls, &sig, &args)
            }
            // 31: GetObjectClass(env, obj)
            31 => {
                let cls = self.get_class_name(a1);
                self.get_or_create_class(&cls)
            }
            // 32: IsInstanceOf(env, obj, clazz)
            32 => {
                if a1 == 0 {
                    1
                } else {
                    let oc = self.get_class_name(a1);
                    let tc = self.get_class_name(a2);
                    u64::from(oc == tc || tc == "java/lang/Object")
                }
            }
            // 33: GetMethodID(env, clazz, name, sig)
            // 113: GetStaticMethodID(env, clazz, name, sig)
            33 | 113 => {
                let is_static = idx == 113;
                let cls = self.get_class_name(a1);
                let name = uc.read_c_string(a2).unwrap_or_default();
                let sig = uc.read_c_string(a3).unwrap_or_default();
                if !bridge.accept_method(&cls, &name, &sig, is_static) {
                    if self.debug {
                        log::debug!(target: "jni", "Get{}MethodID REJECTED: {}->{}{}",
                            if is_static { "Static" } else { "" },
                            cls,
                            name,
                            sig
                        );
                    }
                    self.throw_exception(
                        "java/lang/NoSuchMethodError",
                        &format!("{}->{}{}", cls, name, sig),
                    );
                    0
                } else {
                    let key = (cls.clone(), name.clone(), sig.clone(), is_static);
                    let mid = if let Some(&cached) = self.method_cache.get(&key) {
                        cached
                    } else {
                        let id = self.next_mid;
                        self.next_mid += 4;
                        self.methods.insert(
                            id,
                            MethodId {
                                class_name: cls.clone(),
                                name: name.clone(),
                                sig: sig.clone(),
                            },
                        );
                        self.method_cache.insert(key, id);
                        id
                    };
                    if self.debug {
                        log::debug!(target: "jni", "Get{}MethodID({}->{}{}) = 0x{:x}",
                            if is_static { "Static" } else { "" },
                            cls,
                            name,
                            sig,
                            mid
                        );
                    }
                    mid
                }
            }
            // 34..=63: Call*Method{,V,A}
            34..=63 => {
                let rel = idx - 34;
                let kind = rel / 3; // 0=Obj, 1=Bool, 2=Byte, 3=Char, 4=Short, 5=Int, 6=Long, 7=Float, 8=Double, 9=Void
                let variant = rel % 3; // 0=..., 1=V, 2=A
                let style = match variant {
                    0 => CallStyle::Variadic { first_gpr: 3 },
                    1 => CallStyle::VaList { reg_idx: 3 },
                    _ => CallStyle::JValueArray { reg_idx: 3 },
                };
                self.dispatch_instance_call(uc, a1, a2, style, kind, bridge)
            }
            // 64..=93: CallNonvirtual*Method{,V,A}
            64..=93 => {
                let rel = idx - 64;
                let kind = rel / 3;
                let variant = rel % 3;
                let style = match variant {
                    0 => CallStyle::Variadic { first_gpr: 4 },
                    1 => CallStyle::VaList { reg_idx: 4 },
                    _ => CallStyle::JValueArray { reg_idx: 4 },
                };
                self.dispatch_instance_call(uc, a1, a3, style, kind, bridge)
            }
            // 94: GetFieldID / 144: GetStaticFieldID
            94 | 144 => {
                let is_static = idx == 144;
                let cls = self.get_class_name(a1);
                let name = uc.read_c_string(a2).unwrap_or_default();
                let sig = uc.read_c_string(a3).unwrap_or_default();
                let key = (cls.clone(), name.clone(), sig.clone(), is_static);
                let fid = if let Some(&cached) = self.field_cache.get(&key) {
                    cached
                } else {
                    let id = self.next_fid;
                    self.next_fid += 4;
                    self.fields.insert(
                        id,
                        FieldId {
                            class_name: cls.clone(),
                            name: name.clone(),
                            sig: sig.clone(),
                        },
                    );
                    self.field_cache.insert(key, id);
                    id
                };
                if self.debug {
                    log::debug!(target: "jni", "Get{}FieldID({}->{}:{}) = 0x{:x}",
                        if is_static { "Static" } else { "" },
                        cls,
                        name,
                        sig,
                        fid
                    );
                }
                fid
            }
            // 95..=103: Get*Field(env, obj, fid)
            95..=103 => {
                let Some(f) = self.fields.get(&a2).cloned() else {
                    let _ = uc.reg_write_u64(reg::X0, 0);
                    return;
                };
                let val = bridge.get_field(self, a1, &f.class_name, &f.name, &f.sig);
                if idx == 102 || idx == 103 {
                    let _ = uc.reg_write_u64(reg::D0, val.as_u64());
                }
                val.as_u64()
            }
            // 104..=112: Set*Field(env, obj, fid, val)
            104..=112 => {
                if let Some(f) = self.fields.get(&a2).cloned() {
                    let val = match idx {
                        104 => JniValue::Object(a3),
                        105 => JniValue::Bool((a3 & 0xFF) != 0),
                        106 => JniValue::Byte(a3 as i8),
                        107 => JniValue::Char(a3 as u16),
                        108 => JniValue::Short(a3 as i16),
                        109 => JniValue::Int(a3 as i32),
                        110 => JniValue::Long(if uc.abi() == ArmAbi::Arm32 {
                            jni_field_argument(uc, true) as i64
                        } else {
                            a3 as i64
                        }),
                        111 => {
                            JniValue::Float(f32::from_bits(jni_field_argument(uc, false) as u32))
                        }
                        _ => JniValue::Double(f64::from_bits(jni_field_argument(uc, true))),
                    };
                    bridge.set_field(self, a1, &f.class_name, &f.name, &f.sig, val);
                }
                0
            }
            // 114..=143: CallStatic*Method{,V,A}
            114..=143 => {
                let rel = idx - 114;
                let kind = rel / 3;
                let variant = rel % 3;
                let style = match variant {
                    0 => CallStyle::Variadic { first_gpr: 3 },
                    1 => CallStyle::VaList { reg_idx: 3 },
                    _ => CallStyle::JValueArray { reg_idx: 3 },
                };
                let Some(m) = self.methods.get(&a2).cloned() else {
                    let _ = uc.reg_write_u64(reg::X0, 0);
                    return;
                };
                let args = read_jni_args(uc, &m.sig, style);
                if self.debug {
                    log::debug!(target: "jni", "CallStatic {}->{}{}", m.class_name, m.name, m.sig);
                }
                let val = bridge.call_static_method(self, &m.class_name, &m.name, &m.sig, &args);
                if kind == 7 || kind == 8 {
                    let _ = uc.reg_write_u64(reg::D0, val.as_u64());
                }
                val.as_u64()
            }
            // 145..=153: GetStatic*Field(env, clazz, fid)
            145..=153 => {
                let Some(f) = self.fields.get(&a2).cloned() else {
                    let _ = uc.reg_write_u64(reg::X0, 0);
                    return;
                };
                let val = bridge.get_static_field(self, &f.class_name, &f.name, &f.sig);
                if idx == 152 || idx == 153 {
                    let _ = uc.reg_write_u64(reg::D0, val.as_u64());
                }
                val.as_u64()
            }
            // 154..=162: SetStatic*Field(env, clazz, fid, val)
            154..=162 => {
                if let Some(f) = self.fields.get(&a2).cloned() {
                    let val = match idx {
                        154 => JniValue::Object(a3),
                        155 => JniValue::Bool((a3 & 0xFF) != 0),
                        156 => JniValue::Byte(a3 as i8),
                        157 => JniValue::Char(a3 as u16),
                        158 => JniValue::Short(a3 as i16),
                        159 => JniValue::Int(a3 as i32),
                        160 => JniValue::Long(if uc.abi() == ArmAbi::Arm32 {
                            jni_field_argument(uc, true) as i64
                        } else {
                            a3 as i64
                        }),
                        161 => {
                            JniValue::Float(f32::from_bits(jni_field_argument(uc, false) as u32))
                        }
                        _ => JniValue::Double(f64::from_bits(jni_field_argument(uc, true))),
                    };
                    bridge.set_static_field(self, &f.class_name, &f.name, &f.sig, val);
                }
                0
            }
            // 163: NewString(env, unicode, len)
            163 => {
                let len = a2 as usize;
                let bytes = uc.mem_read_vec(a1, len * 2).unwrap_or_default();
                let u16s: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let s = String::from_utf16_lossy(&u16s);
                self.new_string(s)
            }
            // 164: GetStringLength(env, str)
            164 => self
                .get_string(a1)
                .map(|s| s.encode_utf16().count() as u64)
                .unwrap_or(0),
            // 165: GetStringChars(env, str, isCopy)
            165 => {
                if a2 != 0 {
                    let _ = uc.mem_write(a2, &[1u8]);
                }
                let u16s: Vec<u16> = self
                    .get_string(a1)
                    .map(|s| s.encode_utf16().collect())
                    .unwrap_or_default();
                let mut raw = Vec::with_capacity((u16s.len() + 1) * 2);
                for c in u16s {
                    raw.extend_from_slice(&c.to_le_bytes());
                }
                raw.extend_from_slice(&[0, 0]);
                let ptr = self.alloc_jni_mem(raw.len());
                let _ = uc.mem_write(ptr, &raw);
                ptr
            }
            // 166: ReleaseStringChars / 170: ReleaseStringUTFChars / 225: ReleaseStringCritical
            166 | 170 | 225 => 0,
            // 167: NewStringUTF(env, utf)
            167 => {
                let s = uc.read_c_string(a1).unwrap_or_default();
                self.new_string(s)
            }
            // 168: GetStringUTFLength(env, str)
            168 => self.get_string(a1).map(|s| s.len() as u64).unwrap_or(0),
            // 169: GetStringUTFChars(env, str, isCopy)
            169 => {
                if a2 != 0 {
                    let _ = uc.mem_write(a2, &[1u8]);
                }
                let s = self.get_string(a1).unwrap_or("").to_string();
                let mut bytes = s.into_bytes();
                bytes.push(0);
                let ptr = self.alloc_jni_mem(bytes.len());
                let _ = uc.mem_write(ptr, &bytes);
                ptr
            }
            // 171: GetArrayLength(env, arr)
            171 => match self.objects.get(&a1) {
                Some(DvmObject::ByteArray(b)) => b.len() as u64,
                Some(DvmObject::IntArray(v)) => v.len() as u64,
                Some(DvmObject::LongArray(v)) => v.len() as u64,
                Some(DvmObject::ObjectArray { elements, .. }) => elements.len() as u64,
                _ => 0,
            },
            // 172: NewObjectArray(env, len, clazz, init)
            172 => {
                let len = a1 as usize;
                let cls = self.get_class_name(a2);
                self.new_object_array(&cls, vec![a3; len])
            }
            // 173: GetObjectArrayElement(env, arr, idx)
            173 => match self.objects.get(&a1) {
                Some(DvmObject::ObjectArray { elements, .. }) => {
                    elements.get(a2 as usize).copied().unwrap_or(0)
                }
                _ => 0,
            },
            // 174: SetObjectArrayElement(env, arr, idx, val)
            174 => {
                if let Some(DvmObject::ObjectArray { elements, .. }) = self.objects.get_mut(&a1)
                    && let Some(slot) = elements.get_mut(a2 as usize)
                {
                    *slot = a3;
                }
                0
            }
            // 175: NewBooleanArray / 176: NewByteArray
            175 | 176 => self.new_byte_array(vec![0u8; a1 as usize]),
            // 179: NewIntArray
            179 => self.insert_object(DvmObject::IntArray(vec![0i32; a1 as usize])),
            // 180: NewLongArray
            180 => self.insert_object(DvmObject::LongArray(vec![0i64; a1 as usize])),
            // 183: GetBooleanArrayElements / 184: GetByteArrayElements / 222: GetPrimitiveArrayCritical
            183 | 184 | 222 => {
                if a2 != 0 {
                    let _ = uc.mem_write(a2, &[1u8]);
                }
                let bytes = match self.objects.get(&a1) {
                    Some(DvmObject::ByteArray(b)) => b.clone(),
                    Some(DvmObject::IntArray(v)) => {
                        v.iter().flat_map(|x| x.to_le_bytes()).collect()
                    }
                    Some(DvmObject::LongArray(v)) => {
                        v.iter().flat_map(|x| x.to_le_bytes()).collect()
                    }
                    _ => Vec::new(),
                };
                let ptr = self.alloc_jni_mem(bytes.len().max(16));
                if !bytes.is_empty() {
                    let _ = uc.mem_write(ptr, &bytes);
                }
                self.pinned_arrays.insert(ptr, a1);
                ptr
            }
            // 191: ReleaseBooleanArrayElements / 192: ReleaseByteArrayElements / 223: ReleasePrimitiveArrayCritical
            191 | 192 | 223 => {
                let mode = a3 as i32;
                if mode != JNI_ABORT
                    && let Some(DvmObject::ByteArray(b)) = self.objects.get_mut(&a1)
                {
                    let len = b.len();
                    if len > 0 && a2 != 0 {
                        let _ = uc.mem_read(a2, b);
                    }
                }
                if mode != JNI_COMMIT {
                    self.pinned_arrays.remove(&a2);
                }
                0
            }
            // 199: GetBooleanArrayRegion / 200: GetByteArrayRegion(env, arr, start, len, buf)
            199 | 200 => {
                let start = a2 as usize;
                let len = a3 as usize;
                if let Some(DvmObject::ByteArray(b)) = self.objects.get(&a1)
                    && start + len <= b.len()
                {
                    let _ = uc.mem_write(a4, &b[start..start + len]);
                }
                0
            }
            // 207: SetBooleanArrayRegion / 208: SetByteArrayRegion(env, arr, start, len, buf)
            207 | 208 => {
                let start = a2 as usize;
                let len = a3 as usize;
                if let Ok(src) = uc.mem_read_vec(a4, len)
                    && let Some(DvmObject::ByteArray(b)) = self.objects.get_mut(&a1)
                    && start + len <= b.len()
                {
                    b[start..start + len].copy_from_slice(&src);
                }
                0
            }
            // 215: RegisterNatives(env, clazz, methods, nMethods)
            215 => {
                let cls = self.get_class_name(a1);
                let n = a3 as i32;
                let word = uc.abi().word_size();
                for i in 0..n.max(0) as u64 {
                    let entry = a2 + i * 3 * word;
                    let name_ptr = uc.read_word(entry).unwrap_or(0);
                    let sig_ptr = uc.read_word(entry + word).unwrap_or(0);
                    let fn_ptr = uc.read_word(entry + 2 * word).unwrap_or(0);
                    let mname = uc.read_c_string(name_ptr).unwrap_or_default();
                    let msig = uc.read_c_string(sig_ptr).unwrap_or_default();
                    if self.debug {
                        log::debug!(target: "jni", "RegisterNatives: {}->{}{} => 0x{:x}",
                            cls, mname, msig, fn_ptr
                        );
                    }
                    self.natives.insert((cls.clone(), mname, msig), fn_ptr);
                }
                JNI_OK as u64
            }
            // 216: UnregisterNatives / 217: MonitorEnter / 218: MonitorExit
            216..=218 => JNI_OK as u64,
            // 219: GetJavaVM(env, vm**)
            219 => {
                if a1 != 0 {
                    let _ = uc.write_word(a1, self.javavm_ptr);
                }
                JNI_OK as u64
            }
            // 221: GetStringUTFRegion(env, str, start, len, buf)
            221 => {
                let start = a2 as usize;
                let len = a3 as usize;
                if let Some(s) = self.get_string(a1) {
                    let sub: String = s.chars().skip(start).take(len).collect();
                    let mut bytes = sub.into_bytes();
                    bytes.push(0);
                    let _ = uc.mem_write(a4, &bytes);
                }
                0
            }
            // 228: ExceptionCheck
            228 => u64::from(self.pending_exception != 0),
            // 232: GetObjectRefType
            232 => {
                if a1 == 0 {
                    0
                } else {
                    1
                }
            }
            other => {
                if self.debug {
                    log::debug!(target: "jni", "UNHANDLED JNIEnv index {} (a1=0x{:x}, a2=0x{:x})",
                        other, a1, a2
                    );
                }
                0
            }
        };

        let _ = uc.reg_write_u64(reg::X0, ret);
        if uc.abi() == ArmAbi::Arm32 {
            let _ = uc.reg_write_u64(reg::X1, ret >> 32);
        }
    }

    fn dispatch_instance_call<B: JniBridge>(
        &mut self,
        uc: &impl JniCallFrame,
        obj: JniHandle,
        mid: u64,
        style: CallStyle,
        kind: u16,
        bridge: &mut B,
    ) -> u64 {
        let Some(m) = self.methods.get(&mid).cloned() else {
            return 0;
        };
        let args = read_jni_args(uc, &m.sig, style);
        if self.debug {
            log::debug!(target: "jni", "CallInstance {}->{}{} (obj=0x{:x})",
                m.class_name, m.name, m.sig, obj
            );
        }
        let val = bridge.call_method(self, obj, &m.class_name, &m.name, &m.sig, &args);
        if kind == 7 || kind == 8 {
            let _ = uc.reg_write_u64(reg::D0, val.as_u64());
        }
        val.as_u64()
    }
}
