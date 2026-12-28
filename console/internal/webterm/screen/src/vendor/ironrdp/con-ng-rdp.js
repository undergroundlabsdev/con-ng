let wasm_bindgen = (function(exports) {
    let script_src;
    if (typeof document !== 'undefined' && document.currentScript !== null) {
        script_src = new URL(document.currentScript.src, location.href).toString();
    }

    class Rdp {
        __destroy_into_raw() {
            const ptr = this.__wbg_ptr;
            this.__wbg_ptr = 0;
            RdpFinalization.unregister(this);
            return ptr;
        }
        free() {
            const ptr = this.__destroy_into_raw();
            wasm.__wbg_rdp_free(ptr, 0);
        }
        /**
         * @param {Uint8Array} bytes
         */
        feed(bytes) {
            const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export2);
            const len0 = WASM_VECTOR_LEN;
            wasm.rdp_feed(this.__wbg_ptr, ptr0, len0);
        }
        /**
         * A key by its scan code; from 0xe000 on the extended ones.
         * @param {number} code
         * @param {boolean} down
         */
        key(code, down) {
            wasm.rdp_key(this.__wbg_ptr, code, down);
        }
        /**
         * @param {boolean} scroll
         * @param {boolean} num
         * @param {boolean} caps
         */
        locks(scroll, num, caps) {
            wasm.rdp_locks(this.__wbg_ptr, scroll, num, caps);
        }
        /**
         * A button by the browser's number.
         * @param {number} button
         * @param {boolean} down
         */
        mouseButton(button, down) {
            wasm.rdp_mouseButton(this.__wbg_ptr, button, down);
        }
        /**
         * @param {number} x
         * @param {number} y
         */
        mouseMove(x, y) {
            wasm.rdp_mouseMove(this.__wbg_ptr, x, y);
        }
        /**
         * @param {any} page
         * @param {number} width
         * @param {number} height
         * @param {boolean} plain
         */
        constructor(page, width, height, plain) {
            const ret = wasm.rdp_new(addHeapObject(page), width, height, plain);
            this.__wbg_ptr = ret;
            RdpFinalization.register(this, this.__wbg_ptr, this);
            return this;
        }
        release() {
            wasm.rdp_release(this.__wbg_ptr);
        }
        /**
         * Text as key presses, letter by letter. False: this server takes none, and nothing was sent.
         * @param {string} text
         * @returns {boolean}
         */
        text(text) {
            const ptr0 = passStringToWasm0(text, wasm.__wbindgen_export2, wasm.__wbindgen_export3);
            const len0 = WASM_VECTOR_LEN;
            const ret = wasm.rdp_text(this.__wbg_ptr, ptr0, len0);
            return ret !== 0;
        }
        /**
         * 120 is one notch of a wheel, up or to the right.
         * @param {boolean} vertical
         * @param {number} units
         */
        wheel(vertical, units) {
            wasm.rdp_wheel(this.__wbg_ptr, vertical, units);
        }
        whole() {
            wasm.rdp_whole(this.__wbg_ptr);
        }
    }
    if (Symbol.dispose) Rdp.prototype[Symbol.dispose] = Rdp.prototype.free;
    exports.Rdp = Rdp;
    function __wbg_get_imports() {
        const import0 = {
            __proto__: null,
            __wbg___wbindgen_throw_41e9ee4f547fc59a: function(arg0, arg1) {
                throw new Error(getStringFromWasm0(arg0, arg1));
            },
            __wbg_draw_42663a9d1e724491: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6) {
                getObject(arg0).draw(getArrayU8FromWasm0(arg1, arg2), arg3, arg4, arg5, arg6);
            },
            __wbg_ended_02cd838936d3d930: function(arg0, arg1, arg2, arg3, arg4, arg5) {
                getObject(arg0).ended(getStringFromWasm0(arg1, arg2), arg3 >>> 0, getStringFromWasm0(arg4, arg5));
            },
            __wbg_getRandomValues_a608c4436c19407a: function() { return handleError(function (arg0, arg1) {
                globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
            }, arguments); },
            __wbg_loggedIn_ad79982bc7fc36c7: function(arg0) {
                getObject(arg0).loggedIn();
            },
            __wbg_pointerPlain_42fc54e01ea7fce0: function(arg0, arg1) {
                getObject(arg0).pointerPlain(arg1 !== 0);
            },
            __wbg_pointer_5b8508b65190e42f: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6) {
                getObject(arg0).pointer(getArrayU8FromWasm0(arg1, arg2), arg3, arg4, arg5, arg6);
            },
            __wbg_send_a2c4005697254dd5: function(arg0, arg1, arg2) {
                getObject(arg0).send(getArrayU8FromWasm0(arg1, arg2));
            },
            __wbg_size_45e4751b3adc3908: function(arg0, arg1, arg2) {
                getObject(arg0).size(arg1, arg2);
            },
            __wbindgen_object_drop_ref: function(arg0) {
                takeObject(arg0);
            },
        };
        return {
            __proto__: null,
            "./con-ng-rdp_bg.js": import0,
        };
    }

    const RdpFinalization = (typeof FinalizationRegistry === 'undefined')
        ? { register: () => {}, unregister: () => {} }
        : new FinalizationRegistry(ptr => wasm.__wbg_rdp_free(ptr, 1));

    function addHeapObject(obj) {
        if (heap_next === heap.length) heap.push(heap.length + 1);
        const idx = heap_next;
        heap_next = heap[idx];

        heap[idx] = obj;
        return idx;
    }

    function dropObject(idx) {
        if (idx < 1028) return;
        heap[idx] = heap_next;
        heap_next = idx;
    }

    function getArrayU8FromWasm0(ptr, len) {
        ptr = ptr >>> 0;
        return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
    }

    function getStringFromWasm0(ptr, len) {
        return decodeText(ptr >>> 0, len);
    }

    let cachedUint8ArrayMemory0 = null;
    function getUint8ArrayMemory0() {
        if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
            cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
        }
        return cachedUint8ArrayMemory0;
    }

    function getObject(idx) { return heap[idx]; }

    function handleError(f, args) {
        try {
            return f.apply(this, args);
        } catch (e) {
            wasm.__wbindgen_export(addHeapObject(e));
        }
    }

    let heap = new Array(1024).fill(undefined);
    heap.push(undefined, null, true, false);

    let heap_next = heap.length;

    function passArray8ToWasm0(arg, malloc) {
        const ptr = malloc(arg.length * 1, 1) >>> 0;
        getUint8ArrayMemory0().set(arg, ptr / 1);
        WASM_VECTOR_LEN = arg.length;
        return ptr;
    }

    function passStringToWasm0(arg, malloc, realloc) {
        if (realloc === undefined) {
            const buf = cachedTextEncoder.encode(arg);
            const ptr = malloc(buf.length, 1) >>> 0;
            getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
            WASM_VECTOR_LEN = buf.length;
            return ptr;
        }

        let len = arg.length;
        let ptr = malloc(len, 1) >>> 0;

        const mem = getUint8ArrayMemory0();

        let offset = 0;

        for (; offset < len; offset++) {
            const code = arg.charCodeAt(offset);
            if (code > 0x7F) break;
            mem[ptr + offset] = code;
        }
        if (offset !== len) {
            if (offset !== 0) {
                arg = arg.slice(offset);
            }
            ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
            const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
            const ret = cachedTextEncoder.encodeInto(arg, view);

            offset += ret.written;
            ptr = realloc(ptr, len, offset, 1) >>> 0;
        }

        WASM_VECTOR_LEN = offset;
        return ptr;
    }

    function takeObject(idx) {
        const ret = getObject(idx);
        dropObject(idx);
        return ret;
    }

    let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
    cachedTextDecoder.decode();
    function decodeText(ptr, len) {
        return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
    }

    const cachedTextEncoder = new TextEncoder();

    if (!('encodeInto' in cachedTextEncoder)) {
        cachedTextEncoder.encodeInto = function (arg, view) {
            const buf = cachedTextEncoder.encode(arg);
            view.set(buf);
            return {
                read: arg.length,
                written: buf.length
            };
        };
    }

    let WASM_VECTOR_LEN = 0;

    let wasmModule, wasmInstance, wasm;
    function __wbg_finalize_init(instance, module) {
        wasmInstance = instance;
        wasm = instance.exports;
        wasmModule = module;
        cachedUint8ArrayMemory0 = null;
        return wasm;
    }

    async function __wbg_load(module, imports) {
        if (typeof Response === 'function' && module instanceof Response) {
            if (!module.ok) {
                throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
            }

            if (typeof WebAssembly.instantiateStreaming === 'function') {
                try {
                    return await WebAssembly.instantiateStreaming(module, imports);
                } catch (e) {
                    const validResponse = expectedResponseType(module.type);

                    if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                        console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                    } else { throw e; }
                }
            }

            const bytes = await module.arrayBuffer();
            return await WebAssembly.instantiate(bytes, imports);
        } else {
            const instance = await WebAssembly.instantiate(module, imports);

            if (instance instanceof WebAssembly.Instance) {
                return { instance, module };
            } else {
                return instance;
            }
        }

        function expectedResponseType(type) {
            switch (type) {
                case 'basic': case 'cors': case 'default': return true;
            }
            return false;
        }
    }

    function initSync(module) {
        if (wasm !== undefined) return wasm;


        if (module !== undefined) {
            if (Object.getPrototypeOf(module) === Object.prototype) {
                ({module} = module)
            } else {
                console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
            }
        }

        const imports = __wbg_get_imports();
        if (!(module instanceof WebAssembly.Module)) {
            module = new WebAssembly.Module(module);
        }
        const instance = new WebAssembly.Instance(module, imports);
        return __wbg_finalize_init(instance, module);
    }

    async function __wbg_init(module_or_path) {
        if (wasm !== undefined) return wasm;


        if (module_or_path !== undefined) {
            if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
                ({module_or_path} = module_or_path)
            } else {
                console.warn('using deprecated parameters for the initialization function; pass a single object instead')
            }
        }

        if (module_or_path === undefined && script_src !== undefined) {
            module_or_path = script_src.replace(/\.js$/, "_bg.wasm");
        }
        const imports = __wbg_get_imports();

        if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
            module_or_path = fetch(module_or_path);
        }

        const { instance, module } = await __wbg_load(await module_or_path, imports);

        return __wbg_finalize_init(instance, module);
    }

    return Object.assign(__wbg_init, { initSync }, exports);
})({ __proto__: null });
