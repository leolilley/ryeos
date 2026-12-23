/* @ts-self-types="./ryeos_rune.d.ts" */
import { activate, announceA11y, attachNativeView, cancelA11y, cancelIme, cancelTouchHoldConfirm, claimPickedFile, claimWebFile, destroy, detachNativeViews, exitPointerLock, focusA11y, focusNativeView, hasNativeViewFocus, hideMenu, isWebGestureActive, mount, navigatorPlatformHint, openFilePicker, pastedImage, pickedFile, presented, readPickedFileRange, readPickedFile, readWebFile, releasePickedFile, releaseWebFile, requestPointerLock, scheduleA11yIdle, scheduleA11y, scheduleTouchHoldConfirm, setFullScreen, showMenu, syncA11y, syncAutoscroll, syncCaret, syncClickThrough, syncCopy, syncDropClaimed, syncDrop, syncFamilies, syncFieldCopy, syncGesture, syncInhibitShortcuts, syncKeepAwake, syncKey, syncMediaKeys, syncNativeViews, syncPage, syncRuneFocus, syncScrollX, syncSecondary, syncTabExit, syncTouchHandles, syncVisualViewport, syncWebImages, syncWheel, sync, takePointerTelemetry, takeTouchTelemetry, takeWebGesture, takeWheelMeta, toggleFullScreen, webFile, writePickedFile } from './rune_bridge.js';
import { putRgbaStrip } from './rune_cpu_canvas.js';
import { createGlUploader, disposeGlUploader, isGlLost, uploadGlRects } from './rune_cpu_canvas_gl.js';
import { canvasHiddenOrDetached, dispatchGpuFallback, dispatchPanic, disposeWebglWatch, gpuSummary, isChromiumBrowser, isSoftwareDevice, popScopes, probeWebGpuCanvas, pushScopes, restoreGpu, unconfigureWebGpuCanvas, watchGpu, watchWebglContext, webglWatchLost } from './rune_health.js';
import { createOwnedCanvas, removeOwnedCanvas } from './rune_js_bridge.js';
import { beginPartialReplay, canDivert, divert, endReplay, entriesCount, groupScopeOk, popGroupScope, pushGroupScope, rangeReady, replayMissed, settleGroupScopes, settle } from './rune_pipelines.js';
import { addFontFace, assignLink, currentUrl, disposePageLifecycle, fetchBytes, installPageLifecycle, nextIdle, objectUrl, openLink, preferredLanguages, printHtml, printPdf, printRgbaPages, pushUrl, readClipboard, replaceUrl, resolveLink, resolveUrl, revokeUrl, scheduleIdleTask, setConfirmLeave, setCursor, styleInlineCanvas, syncLocation, systemHourCycle, viewport, watchDocumentFonts, watchLocation, writeClipboardImage, writeClipboard } from './rune_platform.js';
import { watchServiceWorkerUpdate } from './rune_service_worker.js';
import { beginRenderPass1, bindEntryBuffer, bindEntryResource, copyBufferToTexture, copyTextureToBuffer, copyTextureToTexture, createBindGroup, createCommandEncoderLabeled, createViewFormat, queueWriteTexture } from './rune_gpu_hot.js';
import { acquireBitmapGpuSource, cancelFetch, closeAnimatedDecoder, closeBitmap, decodeAnimatedFrame, decodeStillImage, decodeSvg, fetchBytes as fetchBytes2, nextTask, openAnimatedDecoder, readBitmapRgba } from './rune_image_from_url.js';
import { wordBounds } from './rune_text_web.js';
import { measureRun, rasterizeBatch, rasterize } from './rune_text_fonts_platform_text.js';
import { browserPlatform } from './rune_text_raster_browser_platform.js';
import { add_passive_listener } from './rune_window_inline0.js';
import * as import1 from "./rune_cpu_canvas_gl.js"
import * as import2 from "./rune_cpu_canvas.js"
import * as import3 from "./rune_platform.js"
import * as import4 from "./rune_platform.js"
import * as import5 from "./rune_platform.js"
import * as import6 from "./rune_health.js"
import * as import7 from "./rune_platform.js"
import * as import8 from "./rune_health.js"
import * as import9 from "./rune_bridge.js"
import * as import10 from "./rune_bridge.js"
import * as import11 from "./rune_bridge.js"
import * as import12 from "./rune_bridge.js"
import * as import13 from "./rune_platform.js"
import * as import14 from "./rune_pipelines.js"
import * as import15 from "./rune_text_web.js"
import * as import16 from "./rune_text_raster_browser_platform.js"
import * as import17 from "./rune_image_from_url.js"


/**
 * JavaScript-facing handle returned by [`mount_rune_island`].
 *
 * Supports multiple independent islands on one page and idempotent [`Self::unmount`] (safe under
 * React `<StrictMode>` mount → unmount → remount cycles). Dropping the handle also unmounts the
 * island and removes any Rune-owned child `<canvas>`.
 */
export class JsIslandHandle {
    static __wrap(ptr) {
        const obj = Object.create(JsIslandHandle.prototype);
        obj.__wbg_ptr = ptr;
        JsIslandHandleFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        JsIslandHandleFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_jsislandhandle_free(ptr, 0);
    }
    /**
     * Whether the underlying island is currently mounted and has not been unmounted.
     * @returns {boolean}
     */
    is_mounted() {
        const ret = wasm.jsislandhandle_is_mounted(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * Registered name of this island.
     * @returns {string}
     */
    name() {
        let deferred1_0;
        let deferred1_1;
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
            wasm.jsislandhandle_name(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            deferred1_0 = r0;
            deferred1_1 = r1;
            return getStringFromWasm0(r0, r1);
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
            wasm.__wbindgen_export5(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * Unmounts the island, detaching its observers, listeners, and runtime, and removing any
     * `<canvas>` Rune created inside a container host element. Safe to call more than once.
     */
    unmount() {
        wasm.jsislandhandle_unmount(this.__wbg_ptr);
    }
    /**
     * Delivers a JSON-encoded props update to the island.
     *
     * Returns an error if the handle has already been unmounted or if parsing `props_json` fails.
     * @param {string} props_json
     */
    update(props_json) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
            const ptr0 = passStringToWasm0(props_json, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len0 = WASM_VECTOR_LEN;
            wasm.jsislandhandle_update(retptr, this.__wbg_ptr, ptr0, len0);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            if (r1) {
                throw takeObject(r0);
            }
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
}
if (Symbol.dispose) JsIslandHandle.prototype[Symbol.dispose] = JsIslandHandle.prototype.free;

/**
 * Hand the renderer one font file. The page calls this for each coverage
 * face it fetched, then `start`; a face that failed to load is just absent.
 * @param {Uint8Array} bytes
 */
export function add_font(bytes) {
    const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
    const len0 = WASM_VECTOR_LEN;
    wasm.add_font(ptr0, len0);
}

/**
 * Mounts the registered Rune island `name` into `element`.
 *
 * `element` may be either an `HTMLCanvasElement` (mounted directly and preserved on unmount) or a
 * container `HTMLElement` (Rune creates a `100% × 100%` child `<canvas>` and removes it on
 * unmount). Passing a container element is recommended for React `<StrictMode>` so each remount
 * receives a fresh `<canvas>`. When `props_json` is omitted (`null`/`undefined`) or blank, `"{}"`
 * is passed to the island factory.
 * @param {Element} element
 * @param {string} name
 * @param {string | null} [props_json]
 * @returns {JsIslandHandle}
 */
export function mount_rune_island(element, name, props_json) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passStringToWasm0(name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        var ptr1 = isLikeNone(props_json) ? 0 : passStringToWasm0(props_json, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        var len1 = WASM_VECTOR_LEN;
        wasm.mount_rune_island(retptr, addHeapObject(element), ptr0, len0, ptr1, len1);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
        if (r2) {
            throw takeObject(r1);
        }
        return JsIslandHandle.__wrap(r0);
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

/**
 * The page's entry point, after its fonts.
 */
export function start() {
    wasm.start();
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_boolean_get_5b446f51afd21013: function(arg0) {
            const v = getObject(arg0);
            const ret = typeof(v) === 'boolean' ? v : undefined;
            return isLikeNone(ret) ? 0xFFFFFF : ret ? 1 : 0;
        },
        __wbg___wbindgen_debug_string_4687d8d8c2017d52: function(arg0, arg1) {
            const ret = debugString(getObject(arg1));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_is_falsy_16bd49b68658263e: function(arg0) {
            const ret = !getObject(arg0);
            return ret;
        },
        __wbg___wbindgen_is_function_1f9d30630b8b1d3d: function(arg0) {
            const ret = typeof(getObject(arg0)) === 'function';
            return ret;
        },
        __wbg___wbindgen_is_null_e343b7d08827ba72: function(arg0) {
            const ret = getObject(arg0) === null;
            return ret;
        },
        __wbg___wbindgen_is_object_3c45d4f2dde4e749: function(arg0) {
            const val = getObject(arg0);
            const ret = typeof(val) === 'object' && val !== null;
            return ret;
        },
        __wbg___wbindgen_is_undefined_8865fb403f8fe9d8: function(arg0) {
            const ret = getObject(arg0) === undefined;
            return ret;
        },
        __wbg___wbindgen_jsval_eq_02babf21faa37971: function(arg0, arg1) {
            const ret = getObject(arg0) === getObject(arg1);
            return ret;
        },
        __wbg___wbindgen_memory_caa4a6165639c8b5: function() {
            const ret = wasm.memory;
            return addHeapObject(ret);
        },
        __wbg___wbindgen_number_get_2e0e7dee9f701a71: function(arg0, arg1) {
            const obj = getObject(arg1);
            const ret = typeof(obj) === 'number' ? obj : undefined;
            getDataViewMemory0().setFloat64(arg0 + 8 * 1, isLikeNone(ret) ? 0 : ret, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, !isLikeNone(ret), true);
        },
        __wbg___wbindgen_string_get_0380ccaa2f57f0d9: function(arg0, arg1) {
            const obj = getObject(arg1);
            const ret = typeof(obj) === 'string' ? obj : undefined;
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg___wbindgen_throw_41e9ee4f547fc59a: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg__wbg_cb_unref_dcc1a90847f04c41: function(arg0) {
            getObject(arg0)._wbg_cb_unref();
        },
        __wbg_abort_f78b99d80248bacb: function(arg0) {
            getObject(arg0).abort();
        },
        __wbg_acquireBitmapGpuSource_494a749a2cd0cc93: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = acquireBitmapGpuSource(arg0 >>> 0, arg1 >>> 0, arg2 >>> 0);
            return addHeapObject(ret);
        }, arguments); },
        __wbg_activate_99c989a9997db49b: function(arg0) {
            activate(getObject(arg0));
        },
        __wbg_activeElement_69b55e3697f14d9b: function(arg0) {
            const ret = getObject(arg0).activeElement;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_addEventListener_4d0db17c671ea324: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            getObject(arg0).addEventListener(getStringFromWasm0(arg1, arg2), getObject(arg3));
        }, arguments); },
        __wbg_addFontFace_3bbd0a8dd682545f: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7) {
            addFontFace(getStringFromWasm0(arg0, arg1), getArrayU8FromWasm0(arg2, arg3), getStringFromWasm0(arg4, arg5), getStringFromWasm0(arg6, arg7));
        }, arguments); },
        __wbg_addListener_9c6dc1a2122ca548: function() { return handleError(function (arg0, arg1) {
            getObject(arg0).addListener(getObject(arg1));
        }, arguments); },
        __wbg_add_passive_listener_5a9ec936e6d4ebae: function(arg0, arg1, arg2, arg3) {
            add_passive_listener(getObject(arg0), getStringFromWasm0(arg1, arg2), getObject(arg3));
        },
        __wbg_altKey_1e5fe17a42050103: function(arg0) {
            const ret = getObject(arg0).altKey;
            return ret;
        },
        __wbg_altKey_cfb4c4fab9a7d0d0: function(arg0) {
            const ret = getObject(arg0).altKey;
            return ret;
        },
        __wbg_announceA11y_634e47de31b98e08: function(arg0, arg1, arg2, arg3) {
            announceA11y(getObject(arg0), getStringFromWasm0(arg1, arg2), arg3 !== 0);
        },
        __wbg_appendChild_fb8c52e7dd8484ea: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg0).appendChild(getObject(arg1));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_architecture_08f9da94c60fb3be: function(arg0, arg1) {
            const ret = getObject(arg1).architecture;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_arrayBuffer_f07be74819944ea2: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).arrayBuffer();
            return addHeapObject(ret);
        }, arguments); },
        __wbg_assignLink_ae5caa2e62b481c8: function() { return handleError(function (arg0, arg1) {
            assignLink(getStringFromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_assign_02ce1efa4c15043f: function() { return handleError(function (arg0, arg1, arg2) {
            getObject(arg0).assign(getStringFromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_attachNativeView_310a4c8340f8e649: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            attachNativeView(getObject(arg0), getStringFromWasm0(arg1, arg2), getObject(arg3), getObject(arg4), arg5 !== 0);
        },
        __wbg_beginPartialReplay_fe9f10b86882982d: function(arg0, arg1, arg2) {
            const ret = beginPartialReplay(getObject(arg0), getObject(arg1), arg2 >>> 0);
            return ret;
        },
        __wbg_beginRenderPass1_875f1e5c951e1d40: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11) {
            const ret = beginRenderPass1(getObject(arg0), getObject(arg1), getObject(arg2), arg3 !== 0, arg4 >>> 0, getObject(arg5), arg6 !== 0, arg7, arg8, arg9, arg10, arg11 !== 0);
            return addHeapObject(ret);
        },
        __wbg_beginRenderPass_fe3fd4fdbc1daf60: function(arg0, arg1) {
            const ret = getObject(arg0).beginRenderPass(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_bindEntryBuffer_3fa2f971347a8923: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = bindEntryBuffer(arg0 >>> 0, getObject(arg1), arg2, arg3 !== 0, arg4);
            return addHeapObject(ret);
        },
        __wbg_bindEntryResource_1ba372a453017757: function(arg0, arg1) {
            const ret = bindEntryResource(arg0 >>> 0, getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_blockSize_1e07d486d3f2411b: function(arg0) {
            const ret = getObject(arg0).blockSize;
            return ret;
        },
        __wbg_body_4e088733babc630d: function(arg0) {
            const ret = getObject(arg0).body;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_body_e549239eaff082e1: function(arg0) {
            const ret = getObject(arg0).body;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_brand_e6d4373323eaa9bb: function(arg0, arg1) {
            const ret = getObject(arg1).brand;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_brands_b63cf910d6b3aae3: function(arg0) {
            const ret = getObject(arg0).brands;
            return addHeapObject(ret);
        },
        __wbg_browserPlatform_cc324f18506c17bb: function(arg0) {
            const ret = browserPlatform();
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_buffer_7afc7cca4d0cf036: function(arg0) {
            const ret = getObject(arg0).buffer;
            return addHeapObject(ret);
        },
        __wbg_button_1aa380c7ca420cd1: function(arg0) {
            const ret = getObject(arg0).button;
            return ret;
        },
        __wbg_buttons_de1e6c7f6de70736: function(arg0) {
            const ret = getObject(arg0).buttons;
            return ret;
        },
        __wbg_byteLength_9f985b8373f1f3fe: function(arg0) {
            const ret = getObject(arg0).byteLength;
            return ret;
        },
        __wbg_call_1875a20c43a36133: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = getObject(arg0).call(getObject(arg1), getObject(arg2), getObject(arg3));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_call_187d372bd5fdd4aa: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).call(getObject(arg1), getObject(arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_call_6137034ef55c9d0f: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg0).call(getObject(arg1));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_canDivert_2f630d94aba19a2c: function(arg0) {
            const ret = canDivert(getObject(arg0));
            return ret;
        },
        __wbg_cancelA11y_bdd0b00ff610fe66: function(arg0) {
            cancelA11y(getObject(arg0));
        },
        __wbg_cancelFetch_74ca4047070639d7: function(arg0) {
            cancelFetch(arg0 >>> 0);
        },
        __wbg_cancelIme_dbf3968be03ab5c4: function(arg0) {
            cancelIme(getObject(arg0));
        },
        __wbg_cancelTouchHoldConfirm_92e7661b37c51708: function(arg0) {
            cancelTouchHoldConfirm(getObject(arg0));
        },
        __wbg_cancel_7c2a08c8db4c73f3: function(arg0) {
            const ret = getObject(arg0).cancel();
            return addHeapObject(ret);
        },
        __wbg_canvasHiddenOrDetached_e46ef4912cf7e5b1: function(arg0) {
            const ret = canvasHiddenOrDetached(getObject(arg0));
            return ret;
        },
        __wbg_claimPickedFile_c11a1631c09d195d: function(arg0) {
            const ret = claimPickedFile(arg0 >>> 0);
            return ret;
        },
        __wbg_claimWebFile_756916297507a47d: function(arg0) {
            const ret = claimWebFile(arg0 >>> 0);
            return ret;
        },
        __wbg_clearTimeout_c7bc4c3c7a7774af: function(arg0, arg1) {
            getObject(arg0).clearTimeout(arg1);
        },
        __wbg_clientHeight_33dd2a2c8630a1f1: function(arg0) {
            const ret = getObject(arg0).clientHeight;
            return ret;
        },
        __wbg_clientLeft_e7860636d02f84cb: function(arg0) {
            const ret = getObject(arg0).clientLeft;
            return ret;
        },
        __wbg_clientTop_9c0951f0838a2da4: function(arg0) {
            const ret = getObject(arg0).clientTop;
            return ret;
        },
        __wbg_clientWidth_08d5512595aacb73: function(arg0) {
            const ret = getObject(arg0).clientWidth;
            return ret;
        },
        __wbg_clientX_7337d1cc19b7c2f4: function(arg0) {
            const ret = getObject(arg0).clientX;
            return ret;
        },
        __wbg_clientY_024077879856f2ec: function(arg0) {
            const ret = getObject(arg0).clientY;
            return ret;
        },
        __wbg_clipboard_9bf6a11ffd0b00a8: function(arg0) {
            const ret = getObject(arg0).clipboard;
            return addHeapObject(ret);
        },
        __wbg_closeAnimatedDecoder_92854bf8af81eaf2: function(arg0) {
            closeAnimatedDecoder(getObject(arg0));
        },
        __wbg_closeBitmap_b5d67a1ff3808f67: function(arg0) {
            closeBitmap(arg0 >>> 0);
        },
        __wbg_code_422d539f5d7bacbb: function(arg0, arg1) {
            const ret = getObject(arg1).code;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_configure_ae24b68c50f8021d: function() { return handleError(function (arg0, arg1) {
            getObject(arg0).configure(getObject(arg1));
        }, arguments); },
        __wbg_contentRect_65cd41b1e711b4e1: function(arg0) {
            const ret = getObject(arg0).contentRect;
            return addHeapObject(ret);
        },
        __wbg_copyBufferToBuffer_d57d7b4105539ae8: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            getObject(arg0).copyBufferToBuffer(getObject(arg1), arg2, getObject(arg3), arg4, arg5);
        },
        __wbg_copyBufferToTexture_5e09095e3ad8fc63: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11, arg12, arg13, arg14, arg15) {
            copyBufferToTexture(getObject(arg0), getObject(arg1), arg2, arg3 !== 0, arg4 >>> 0, arg5 !== 0, arg6 >>> 0, getObject(arg7), arg8 >>> 0, arg9 >>> 0, arg10 >>> 0, arg11 >>> 0, getObject(arg12), arg13 >>> 0, arg14 >>> 0, arg15 >>> 0);
        },
        __wbg_copyExternalImageToTexture_4bb59afd03f2dde7: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            getObject(arg0).copyExternalImageToTexture(getObject(arg1), getObject(arg2), getObject(arg3));
        }, arguments); },
        __wbg_copyTextureToBuffer_7aee2438a49ab0ef: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11, arg12, arg13, arg14, arg15) {
            copyTextureToBuffer(getObject(arg0), getObject(arg1), arg2 >>> 0, arg3 >>> 0, arg4 >>> 0, arg5 >>> 0, getObject(arg6), getObject(arg7), arg8, arg9 !== 0, arg10 >>> 0, arg11 !== 0, arg12 >>> 0, arg13 >>> 0, arg14 >>> 0, arg15 >>> 0);
        },
        __wbg_copyTextureToTexture_077bf7e5a5539462: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11, arg12, arg13, arg14, arg15) {
            copyTextureToTexture(getObject(arg0), getObject(arg1), arg2 >>> 0, arg3 >>> 0, arg4 >>> 0, arg5 >>> 0, getObject(arg6), getObject(arg7), arg8 >>> 0, arg9 >>> 0, arg10 >>> 0, arg11 >>> 0, getObject(arg12), arg13 >>> 0, arg14 >>> 0, arg15 >>> 0);
        },
        __wbg_createBindGroupLayout_2361eccd354d56c6: function(arg0, arg1) {
            const ret = getObject(arg0).createBindGroupLayout(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createBindGroup_fcd1e5c770716108: function(arg0, arg1, arg2, arg3) {
            const ret = createBindGroup(getObject(arg0), getObject(arg1), getObject(arg2), getObject(arg3));
            return addHeapObject(ret);
        },
        __wbg_createBuffer_33f9e5c5d9aef9c2: function(arg0, arg1) {
            const ret = getObject(arg0).createBuffer(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createCommandEncoderLabeled_ac9d808336405c8b: function(arg0, arg1) {
            const ret = createCommandEncoderLabeled(getObject(arg0), getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createCommandEncoder_17729ef89e1333b2: function(arg0) {
            const ret = getObject(arg0).createCommandEncoder();
            return addHeapObject(ret);
        },
        __wbg_createElement_74049073a11f9c31: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).createElement(getStringFromWasm0(arg1, arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_createGlUploader_54e937591891e0fc: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = createGlUploader(getObject(arg0), arg1 !== 0, getObject(arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_createImageData_eba92f20690e49b9: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).createImageData(arg1, arg2);
            return addHeapObject(ret);
        }, arguments); },
        __wbg_createOwnedCanvas_612971753b88a22d: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = createOwnedCanvas(getObject(arg0), getStringFromWasm0(arg1, arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_createPipelineLayout_43eee653ee59572d: function(arg0, arg1) {
            const ret = getObject(arg0).createPipelineLayout(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createRenderPipeline_8293c568a455d1d4: function(arg0, arg1) {
            const ret = getObject(arg0).createRenderPipeline(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createSampler_7dbacbdbcd5758c3: function(arg0, arg1) {
            const ret = getObject(arg0).createSampler(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createShaderModule_03775fe54553f1ce: function(arg0, arg1) {
            const ret = getObject(arg0).createShaderModule(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createTexture_3d94b98a1c64a09a: function(arg0, arg1) {
            const ret = getObject(arg0).createTexture(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createViewFormat_2c839976fb150ffd: function(arg0, arg1) {
            const ret = createViewFormat(getObject(arg0), getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_createView_c42d487cc0d555eb: function(arg0) {
            const ret = getObject(arg0).createView();
            return addHeapObject(ret);
        },
        __wbg_createView_f1c2a21973a02972: function(arg0, arg1) {
            const ret = getObject(arg0).createView(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_crypto_d3d085052e9d631f: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).crypto;
            return addHeapObject(ret);
        }, arguments); },
        __wbg_cssText_390c5f88c56beff1: function(arg0, arg1) {
            const ret = getObject(arg1).cssText;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_ctrlKey_282349f48e6cb157: function(arg0) {
            const ret = getObject(arg0).ctrlKey;
            return ret;
        },
        __wbg_ctrlKey_8b5101745e8782fa: function(arg0) {
            const ret = getObject(arg0).ctrlKey;
            return ret;
        },
        __wbg_currentUrl_97ed954526ad38e6: function(arg0) {
            const ret = currentUrl();
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_decodeAnimatedFrame_7418c75c41e7b639: function(arg0, arg1, arg2) {
            const ret = decodeAnimatedFrame(getObject(arg0), arg1 >>> 0, arg2 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_decodeStillImage_dec2df1f452c2896: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9) {
            const ret = decodeStillImage(getArrayU8FromWasm0(arg0, arg1), getStringFromWasm0(arg2, arg3), arg4 >>> 0, arg5 >>> 0, arg6 >>> 0, arg7 >>> 0, arg8 >>> 0, arg9 !== 0);
            return addHeapObject(ret);
        },
        __wbg_decodeSvg_541a9cc39f08bf8b: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = decodeSvg(getArrayU8FromWasm0(arg0, arg1), arg2 >>> 0, arg3 >>> 0, arg4 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_deltaMode_6280d8266d5520f5: function(arg0) {
            const ret = getObject(arg0).deltaMode;
            return ret;
        },
        __wbg_deltaX_d330516e89f03877: function(arg0) {
            const ret = getObject(arg0).deltaX;
            return ret;
        },
        __wbg_deltaY_7abc8fc9878d0002: function(arg0) {
            const ret = getObject(arg0).deltaY;
            return ret;
        },
        __wbg_description_c91e5929c0277afd: function(arg0, arg1) {
            const ret = getObject(arg1).description;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_destroy_43c6af7639de4f9b: function(arg0) {
            getObject(arg0).destroy();
        },
        __wbg_destroy_b4afc9057a54ffc2: function(arg0) {
            getObject(arg0).destroy();
        },
        __wbg_destroy_c606f9024252daea: function(arg0) {
            getObject(arg0).destroy();
        },
        __wbg_destroy_c9d2a7635f21cd57: function(arg0) {
            destroy(getObject(arg0));
        },
        __wbg_detachNativeViews_9845a80c72de155c: function(arg0) {
            detachNativeViews(getObject(arg0));
        },
        __wbg_devicePixelContentBoxSize_83d4c55aa7829e7a: function(arg0) {
            const ret = getObject(arg0).devicePixelContentBoxSize;
            return addHeapObject(ret);
        },
        __wbg_devicePixelRatio_7d39e9af5448d3d4: function(arg0) {
            const ret = getObject(arg0).devicePixelRatio;
            return ret;
        },
        __wbg_device_44a38db0d92d2c79: function(arg0, arg1) {
            const ret = getObject(arg1).device;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_disconnect_1eac4c705724307d: function(arg0) {
            getObject(arg0).disconnect();
        },
        __wbg_disconnect_7fcd2c742214cafa: function(arg0) {
            getObject(arg0).disconnect();
        },
        __wbg_dispatchGpuFallback_45f55d415de12fcb: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = dispatchGpuFallback(getObject(arg0), getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
            return ret;
        },
        __wbg_dispatchPanic_e52ceb0ff0d7dfda: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7) {
            const ret = dispatchPanic(getObject(arg0), getStringFromWasm0(arg1, arg2), getObject(arg3), getStringFromWasm0(arg4, arg5), getObject(arg6), arg7 !== 0);
            return ret;
        },
        __wbg_disposeGlUploader_99fd1b935cbc5487: function(arg0, arg1) {
            disposeGlUploader(getObject(arg0), getObject(arg1));
        },
        __wbg_disposePageLifecycle_12432543594711c5: function(arg0) {
            disposePageLifecycle(getObject(arg0));
        },
        __wbg_disposeWebglWatch_953b4a082845ae12: function(arg0) {
            disposeWebglWatch(getObject(arg0));
        },
        __wbg_divert_1333ee98d6c24da2: function(arg0) {
            const ret = divert(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_documentElement_3f718a9a39a893d3: function(arg0) {
            const ret = getObject(arg0).documentElement;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_document_9854e03c05fc8834: function(arg0) {
            const ret = getObject(arg0).document;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_done_b41a1d26cdb37fb6: function(arg0) {
            const ret = getObject(arg0).done;
            return ret;
        },
        __wbg_draw_c024afc2e211261a: function(arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).draw(arg1 >>> 0, arg2 >>> 0, arg3 >>> 0, arg4 >>> 0);
        },
        __wbg_endReplay_8dd94c9941abd8f4: function(arg0) {
            endReplay(getObject(arg0));
        },
        __wbg_end_e4d0afbd87bf98b8: function(arg0) {
            getObject(arg0).end();
        },
        __wbg_entriesCount_2a26ec45e40f1df4: function(arg0) {
            const ret = entriesCount(getObject(arg0));
            return ret;
        },
        __wbg_error_2a2f689c14845208: function(arg0) {
            const ret = getObject(arg0).error;
            return addHeapObject(ret);
        },
        __wbg_error_c9cf3fc2064683a9: function(arg0) {
            console.error(getObject(arg0));
        },
        __wbg_exitPointerLock_5d79df0da3d16d4b: function(arg0) {
            exitPointerLock(getObject(arg0));
        },
        __wbg_features_07c191e79886c58f: function(arg0) {
            const ret = getObject(arg0).features;
            return addHeapObject(ret);
        },
        __wbg_features_96a67dcea9ec8cd7: function(arg0) {
            const ret = getObject(arg0).features;
            return addHeapObject(ret);
        },
        __wbg_fetchBytes_8f721edf4fb25d47: function(arg0, arg1) {
            const ret = fetchBytes(getStringFromWasm0(arg0, arg1));
            return addHeapObject(ret);
        },
        __wbg_fetchBytes_c718092eef9379f0: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = fetchBytes2(getStringFromWasm0(arg0, arg1), arg2, arg3 >>> 0, arg4 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_fetch_6835957cc060fb0e: function(arg0, arg1) {
            const ret = getObject(arg0).fetch(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_finish_40e2c1332515cc25: function(arg0) {
            const ret = getObject(arg0).finish();
            return addHeapObject(ret);
        },
        __wbg_firstElementChild_d5206a011a5ecd0c: function(arg0) {
            const ret = getObject(arg0).firstElementChild;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_firstElementChild_f6b421e4ab05c00d: function(arg0) {
            const ret = getObject(arg0).firstElementChild;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_focusA11y_b8fbaf260a5db6d5: function(arg0, arg1, arg2) {
            focusA11y(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_focusNativeView_c6c939b96b15957b: function(arg0, arg1, arg2) {
            focusNativeView(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_focus_f740d61348f422e7: function() { return handleError(function (arg0) {
            getObject(arg0).focus();
        }, arguments); },
        __wbg_getAttribute_061ad00c16e2f622: function(arg0, arg1, arg2, arg3) {
            const ret = getObject(arg1).getAttribute(getStringFromWasm0(arg2, arg3));
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_getBoundingClientRect_57152b1a20f3de34: function(arg0) {
            const ret = getObject(arg0).getBoundingClientRect();
            return addHeapObject(ret);
        },
        __wbg_getCoalescedEvents_3167e00b45a44e6b: function(arg0) {
            const ret = getObject(arg0).getCoalescedEvents;
            return addHeapObject(ret);
        },
        __wbg_getCoalescedEvents_5ede508ad5988d75: function(arg0) {
            const ret = getObject(arg0).getCoalescedEvents();
            return addHeapObject(ret);
        },
        __wbg_getComputedStyle_dd0f456804795fd6: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg0).getComputedStyle(getObject(arg1));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_getContext_051324720aa5b7e8: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = getObject(arg0).getContext(getStringFromWasm0(arg1, arg2), getObject(arg3));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_getContext_635e36719cad2623: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).getContext(getStringFromWasm0(arg1, arg2));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_getContext_e567868594d2e0c6: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).getContext(getStringFromWasm0(arg1, arg2));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_getCurrentTexture_3597590afa92f9ff: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).getCurrentTexture();
            return addHeapObject(ret);
        }, arguments); },
        __wbg_getElementById_cc94972b404e4eaa: function(arg0, arg1, arg2) {
            const ret = getObject(arg0).getElementById(getStringFromWasm0(arg1, arg2));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_getElementById_dfa9d72479c5de29: function(arg0, arg1, arg2) {
            const ret = getObject(arg0).getElementById(getStringFromWasm0(arg1, arg2));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_getItem_4c80b7663197c7ff: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = getObject(arg1).getItem(getStringFromWasm0(arg2, arg3));
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_getMappedRange_5e8d10307f51e8d3: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).getMappedRange(arg1, arg2);
            return addHeapObject(ret);
        }, arguments); },
        __wbg_getModifierState_a7178f9f923ce424: function(arg0, arg1) {
            const ret = getObject(arg0).getModifierState(getObject(arg1));
            return ret;
        },
        __wbg_getOwnPropertyDescriptor_544b699e978e9c92: function(arg0, arg1) {
            const ret = Object.getOwnPropertyDescriptor(getObject(arg0), getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_getPreferredCanvasFormat_7ed51856794a3a6c: function(arg0, arg1) {
            const ret = getObject(arg1).getPreferredCanvasFormat();
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_getPropertyPriority_b0b1a8288a4b3f5b: function(arg0, arg1, arg2, arg3) {
            const ret = getObject(arg1).getPropertyPriority(getStringFromWasm0(arg2, arg3));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_getPropertyValue_e90a3628c2de4fb6: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = getObject(arg1).getPropertyValue(getStringFromWasm0(arg2, arg3));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_getRandomValues_d6af6b966cb9aefc: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).getRandomValues(getArrayU8FromWasm0(arg1, arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_getReader_e782bd33388a2c7b: function(arg0) {
            const ret = getObject(arg0).getReader();
            return addHeapObject(ret);
        },
        __wbg_get_31af05bd4842a84f: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(getObject(arg0), getObject(arg1));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_get_658f6698067d9515: function() { return handleError(function (arg0, arg1) {
            const ret = Reflect.get(getObject(arg0), getObject(arg1));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_get_6c896e0571ddae51: function(arg0, arg1) {
            const ret = getObject(arg0)[arg1 >>> 0];
            return addHeapObject(ret);
        },
        __wbg_get_f75619e20cb68514: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = getObject(arg1).get(getStringFromWasm0(arg2, arg3));
            var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            var len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_get_unchecked_288889d017702237: function(arg0, arg1) {
            const ret = getObject(arg0)[arg1 >>> 0];
            return addHeapObject(ret);
        },
        __wbg_gpuSummary_644c7ab922f70b9a: function(arg0, arg1) {
            const ret = gpuSummary(getObject(arg1));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_groupScopeOk_0c4a07d92d516ec6: function(arg0, arg1) {
            const ret = groupScopeOk(getObject(arg0), arg1);
            return ret;
        },
        __wbg_hasAttribute_b009da6c546736e9: function(arg0, arg1, arg2) {
            const ret = getObject(arg0).hasAttribute(getStringFromWasm0(arg1, arg2));
            return ret;
        },
        __wbg_hasFocus_a0ae804216f45b06: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).hasFocus();
            return ret;
        }, arguments); },
        __wbg_hasNativeViewFocus_d0ffc75e3c813a52: function(arg0) {
            const ret = hasNativeViewFocus(getObject(arg0));
            return ret;
        },
        __wbg_hash_70026655de58cb56: function(arg0, arg1) {
            const ret = getObject(arg1).hash;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_hash_c4083658cccb641b: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg1).hash;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_headers_eba93595f8944c2f: function(arg0) {
            const ret = getObject(arg0).headers;
            return addHeapObject(ret);
        },
        __wbg_height_8b8406e71f2e63b8: function(arg0) {
            const ret = getObject(arg0).height;
            return ret;
        },
        __wbg_height_aa756cf29b6d629c: function(arg0) {
            const ret = getObject(arg0).height;
            return ret;
        },
        __wbg_height_c9feb8f4a9a61abc: function(arg0) {
            const ret = getObject(arg0).height;
            return ret;
        },
        __wbg_height_fb13ed9fe991b5f4: function(arg0) {
            const ret = getObject(arg0).height;
            return ret;
        },
        __wbg_height_fc97e1a0c2e7331f: function(arg0) {
            const ret = getObject(arg0).height;
            return ret;
        },
        __wbg_hidden_2ba371ecafe013fa: function(arg0) {
            const ret = getObject(arg0).hidden;
            return ret;
        },
        __wbg_hideMenu_9e0dea9a2dee999d: function(arg0) {
            hideMenu(getObject(arg0));
        },
        __wbg_history_4128e7793fa4758c: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).history;
            return addHeapObject(ret);
        }, arguments); },
        __wbg_href_221703ee1ed727fc: function(arg0, arg1) {
            const ret = getObject(arg1).href;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_href_abc902beb29d526e: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg1).href;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_id_957842593c7d0e05: function(arg0, arg1) {
            const ret = getObject(arg1).id;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_info_e0822b8d7951c681: function(arg0) {
            const ret = getObject(arg0).info;
            return addHeapObject(ret);
        },
        __wbg_inlineSize_edbf0c52598aa763: function(arg0) {
            const ret = getObject(arg0).inlineSize;
            return ret;
        },
        __wbg_innerHeight_7f20e0f1a7c5a573: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).innerHeight;
            return addHeapObject(ret);
        }, arguments); },
        __wbg_innerWidth_1bc526614080537c: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).innerWidth;
            return addHeapObject(ret);
        }, arguments); },
        __wbg_insertBefore_f1ba67809033f6b1: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).insertBefore(getObject(arg1), getObject(arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_installPageLifecycle_6b09177e09ab7ebe: function(arg0, arg1) {
            const ret = installPageLifecycle(getObject(arg0), getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_instanceof_CanvasRenderingContext2d_769208c72dcbf5e6: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof CanvasRenderingContext2D;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Error_80a725f81f2e102d: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof Error;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_HtmlCanvasElement_0a30c11fbbf41841: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof HTMLCanvasElement;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_HtmlElement_32fb153a5a0e2349: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof HTMLElement;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_ImageBitmap_74bea45ee48d3d7a: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof ImageBitmap;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_OffscreenCanvas_f555a827ab5d2552: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof OffscreenCanvas;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_ReadableStreamDefaultReader_15e3dd12c4ea16fd: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof ReadableStreamDefaultReader;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Response_b8758567269c30b2: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof Response;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Uint8Array_828cef2aaacafc31: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof Uint8Array;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_instanceof_Window_82d71df4eddf88bc: function(arg0) {
            let result;
            try {
                result = getObject(arg0) instanceof Window;
            } catch (_) {
                result = false;
            }
            const ret = result;
            return ret;
        },
        __wbg_isArray_e15a2ff68ffdbef2: function(arg0) {
            const ret = Array.isArray(getObject(arg0));
            return ret;
        },
        __wbg_isChromiumBrowser_de294486d2ddaba2: function(arg0) {
            const ret = isChromiumBrowser(getObject(arg0));
            return ret;
        },
        __wbg_isConnected_3c975c49e16d3a29: function(arg0) {
            const ret = getObject(arg0).isConnected;
            return ret;
        },
        __wbg_isFallbackAdapter_36644d97ef598445: function(arg0) {
            const ret = getObject(arg0).isFallbackAdapter;
            return addHeapObject(ret);
        },
        __wbg_isGlLost_bea9a6ee4c1bd76c: function(arg0) {
            const ret = isGlLost(getObject(arg0));
            return ret;
        },
        __wbg_isIntersecting_5d3fdbe3657db3f3: function(arg0) {
            const ret = getObject(arg0).isIntersecting;
            return ret;
        },
        __wbg_isSoftwareDevice_c0f3258c6fed62d5: function(arg0) {
            const ret = isSoftwareDevice(getObject(arg0));
            return ret;
        },
        __wbg_isWebGestureActive_4c1b729628a62156: function(arg0) {
            const ret = isWebGestureActive(getObject(arg0));
            return ret;
        },
        __wbg_is_4b278c0bd3caba97: function(arg0, arg1) {
            const ret = Object.is(getObject(arg0), getObject(arg1));
            return ret;
        },
        __wbg_iterator_e3c31c892080e444: function() {
            const ret = Symbol.iterator;
            return addHeapObject(ret);
        },
        __wbg_key_1193871533b99ae5: function(arg0, arg1) {
            const ret = getObject(arg1).key;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_keys_440be172f17c0265: function(arg0) {
            const ret = Object.keys(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_left_e0a244490fe2f293: function(arg0) {
            const ret = getObject(arg0).left;
            return ret;
        },
        __wbg_length_7f3c00c40364105e: function(arg0) {
            const ret = getObject(arg0).length;
            return ret;
        },
        __wbg_length_d4bdea10311bd9cf: function(arg0) {
            const ret = getObject(arg0).length;
            return ret;
        },
        __wbg_limits_c60fc70c9630f546: function(arg0) {
            const ret = getObject(arg0).limits;
            return addHeapObject(ret);
        },
        __wbg_limits_d5f491698dd19550: function(arg0) {
            const ret = getObject(arg0).limits;
            return addHeapObject(ret);
        },
        __wbg_localStorage_567c24950edbc178: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).localStorage;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_location_9c46e8ada95d3174: function(arg0) {
            const ret = getObject(arg0).location;
            return addHeapObject(ret);
        },
        __wbg_location_c84627eceac83abd: function(arg0) {
            const ret = getObject(arg0).location;
            return ret;
        },
        __wbg_lost_614bfe5c75e677ae: function(arg0) {
            const ret = getObject(arg0).lost;
            return addHeapObject(ret);
        },
        __wbg_mapAsync_b3de8e601d1c5021: function(arg0, arg1, arg2, arg3) {
            const ret = getObject(arg0).mapAsync(arg1 >>> 0, arg2, arg3);
            return addHeapObject(ret);
        },
        __wbg_matchMedia_8a4857f947f11f82: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).matchMedia(getStringFromWasm0(arg1, arg2));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_matches_778d0873b064b1bf: function(arg0) {
            const ret = getObject(arg0).matches;
            return ret;
        },
        __wbg_measureRun_08ebd28ddcabf219: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11) {
            const ret = measureRun(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4), arg5 !== 0, getStringFromWasm0(arg6, arg7), getArrayU32FromWasm0(arg8, arg9), getArrayU32FromWasm0(arg10, arg11));
            const ptr1 = passArrayF64ToWasm0(ret, wasm.__wbindgen_export);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_message_5f8387f0c32b90a7: function(arg0) {
            const ret = getObject(arg0).message;
            return addHeapObject(ret);
        },
        __wbg_message_fb444a3b1a1eac1c: function(arg0, arg1) {
            const ret = getObject(arg1).message;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_metaKey_9c3be2ab835b0148: function(arg0) {
            const ret = getObject(arg0).metaKey;
            return ret;
        },
        __wbg_metaKey_fb78da4d237d5bbb: function(arg0) {
            const ret = getObject(arg0).metaKey;
            return ret;
        },
        __wbg_mount_6adc3207dcf38b89: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10) {
            const ret = mount(getObject(arg0), getObject(arg1), arg2 !== 0, arg3 !== 0, arg4 !== 0, getStringFromWasm0(arg5, arg6), arg7 !== 0, arg8 !== 0, arg9 !== 0, getObject(arg10));
            return addHeapObject(ret);
        },
        __wbg_movementX_b1d3c3973679d356: function(arg0) {
            const ret = getObject(arg0).movementX;
            return ret;
        },
        __wbg_movementY_ec06af437dd2f47b: function(arg0) {
            const ret = getObject(arg0).movementY;
            return ret;
        },
        __wbg_navigatorPlatformHint_313de732c19872ca: function(arg0) {
            const ret = navigatorPlatformHint();
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_navigator_2156486643462a87: function(arg0) {
            const ret = getObject(arg0).navigator;
            return addHeapObject(ret);
        },
        __wbg_new_1a8d2827bd9e1a2e: function() { return handleError(function (arg0) {
            const ret = new ResizeObserver(getObject(arg0));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_new_1dbf7428bba60a42: function(arg0) {
            const ret = new Uint8Array(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_new_2e41357094e99294: function() { return handleError(function () {
            const ret = new AbortController();
            return addHeapObject(ret);
        }, arguments); },
        __wbg_new_343a093a3c2ffb4e: function(arg0, arg1) {
            const ret = new Error(getStringFromWasm0(arg0, arg1));
            return addHeapObject(ret);
        },
        __wbg_new_5502aad30c185fc8: function(arg0, arg1) {
            try {
                var state0 = {a: arg0, b: arg1};
                var cb0 = (arg0, arg1) => {
                    const a = state0.a;
                    state0.a = 0;
                    try {
                        return __wasm_bindgen_func_elem_36638(a, state0.b, arg0, arg1);
                    } finally {
                        state0.a = a;
                    }
                };
                const ret = new Promise(cb0);
                return addHeapObject(ret);
            } finally {
                state0.a = 0;
            }
        },
        __wbg_new_617a8cdb8bb1130e: function() {
            const ret = new Object();
            return addHeapObject(ret);
        },
        __wbg_new_83ca405eae412a62: function() { return handleError(function () {
            const ret = new Headers();
            return addHeapObject(ret);
        }, arguments); },
        __wbg_new_ee2291f50781bf1d: function() {
            const ret = new Array();
            return addHeapObject(ret);
        },
        __wbg_new_ee8cb715333f443d: function() { return handleError(function (arg0) {
            const ret = new IntersectionObserver(getObject(arg0));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_new_from_slice_9a868026ffa4208a: function(arg0, arg1) {
            const ret = new Uint8Array(getArrayU8FromWasm0(arg0, arg1));
            return addHeapObject(ret);
        },
        __wbg_new_with_base_29cdb449ce79d2d5: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = new URL(getStringFromWasm0(arg0, arg1), getStringFromWasm0(arg2, arg3));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_new_with_byte_offset_and_length_2f5d7fc2a828b74d: function(arg0, arg1, arg2) {
            const ret = new Uint8Array(getObject(arg0), arg1 >>> 0, arg2 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_new_with_length_469fcc27bd71672e: function(arg0) {
            const ret = new Array(arg0 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_new_with_str_and_init_4618dee4e950224f: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = new Request(getStringFromWasm0(arg0, arg1), getObject(arg2));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_nextElementSibling_8f66909f2ee45565: function(arg0) {
            const ret = getObject(arg0).nextElementSibling;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_nextIdle_6458816e5d480454: function(arg0) {
            const ret = nextIdle(arg0 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_nextTask_3ca07eb8b0d51bf7: function() {
            const ret = nextTask();
            return addHeapObject(ret);
        },
        __wbg_next_33784799010f1bbe: function(arg0) {
            const ret = getObject(arg0).next;
            return addHeapObject(ret);
        },
        __wbg_next_f4aac29c42af995c: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).next();
            return addHeapObject(ret);
        }, arguments); },
        __wbg_now_84a521bf135ffa6d: function() {
            const ret = performance.now();
            return ret;
        },
        __wbg_now_aa4ccb83129e9e55: function() {
            const ret = Date.now();
            return ret;
        },
        __wbg_objectUrl_bbb0535859ecd86f: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = objectUrl(getArrayU8FromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_observe_d2ab4bf2d4e8bf9b: function(arg0, arg1) {
            getObject(arg0).observe(getObject(arg1));
        },
        __wbg_observe_d2d34ca6fcb958b1: function(arg0, arg1, arg2) {
            getObject(arg0).observe(getObject(arg1), getObject(arg2));
        },
        __wbg_observe_fa02ec4710cff1db: function(arg0, arg1) {
            getObject(arg0).observe(getObject(arg1));
        },
        __wbg_of_c3eeaf412c4e95ae: function(arg0, arg1, arg2, arg3) {
            const ret = Array.of(getObject(arg0), getObject(arg1), getObject(arg2), getObject(arg3));
            return addHeapObject(ret);
        },
        __wbg_of_dde0b9d3265685ee: function(arg0, arg1, arg2) {
            const ret = Array.of(getObject(arg0), getObject(arg1), getObject(arg2));
            return addHeapObject(ret);
        },
        __wbg_offsetX_8086153e620e7990: function(arg0) {
            const ret = getObject(arg0).offsetX;
            return ret;
        },
        __wbg_offsetY_3c34c0320dfd28a4: function(arg0) {
            const ret = getObject(arg0).offsetY;
            return ret;
        },
        __wbg_ok_125878a7db256ecb: function(arg0) {
            const ret = getObject(arg0).ok;
            return ret;
        },
        __wbg_onSubmittedWorkDone_7748bcf90c4bbac0: function(arg0) {
            const ret = getObject(arg0).onSubmittedWorkDone();
            return addHeapObject(ret);
        },
        __wbg_openAnimatedDecoder_87c7a0aacd55fd11: function(arg0, arg1, arg2, arg3) {
            const ret = openAnimatedDecoder(getArrayU8FromWasm0(arg0, arg1), getStringFromWasm0(arg2, arg3));
            return addHeapObject(ret);
        },
        __wbg_openFilePicker_19ba481df19d0f7f: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10) {
            openFilePicker(getObject(arg0), arg1, getStringFromWasm0(arg2, arg3), arg4 !== 0, getStringFromWasm0(arg5, arg6), getStringFromWasm0(arg7, arg8), getStringFromWasm0(arg9, arg10));
        },
        __wbg_openLink_baf4ccc1baf148bd: function() { return handleError(function (arg0, arg1) {
            const ret = openLink(getStringFromWasm0(arg0, arg1));
            return ret;
        }, arguments); },
        __wbg_open_63d11545c91841a8: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5, arg6) {
            const ret = getObject(arg0).open(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4), getStringFromWasm0(arg5, arg6));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_origin_8256f720f80c4471: function(arg0, arg1) {
            const ret = getObject(arg1).origin;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_origin_96d72883773c6d82: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg1).origin;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_ownerDocument_32ced9dbf52cf8d2: function(arg0) {
            const ret = getObject(arg0).ownerDocument;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_parentNode_32afd0d7ad7dca98: function(arg0) {
            const ret = getObject(arg0).parentNode;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_pastedImage_e80ec859ca769158: function(arg0, arg1) {
            const ret = pastedImage(getObject(arg0), arg1 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_pathname_df59b4713c9f39cb: function(arg0, arg1) {
            const ret = getObject(arg1).pathname;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_persisted_038d43540fccd34a: function(arg0) {
            const ret = getObject(arg0).persisted;
            return ret;
        },
        __wbg_pickedFile_edc3e2d0829fea66: function(arg0) {
            const ret = pickedFile(arg0 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_pointerId_1b91f6b6c8f92501: function(arg0) {
            const ret = getObject(arg0).pointerId;
            return ret;
        },
        __wbg_pointerType_266c56088bf865b7: function(arg0) {
            const ret = getObject(arg0).pointerType;
            return addHeapObject(ret);
        },
        __wbg_popErrorScope_a9a98ee823b56ce1: function(arg0) {
            const ret = getObject(arg0).popErrorScope();
            return addHeapObject(ret);
        },
        __wbg_popGroupScope_f24b0fbc344ec62c: function(arg0, arg1) {
            const ret = popGroupScope(getObject(arg0), arg1 !== 0);
            return ret;
        },
        __wbg_popScopes_ec3c1b9ea90af9e2: function(arg0) {
            const ret = popScopes(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_preferredLanguages_b82db0d12e851d8e: function() {
            const ret = preferredLanguages();
            return addHeapObject(ret);
        },
        __wbg_presented_84246227e3ed9fae: function(arg0) {
            presented(getObject(arg0));
        },
        __wbg_pressure_0f845ab1b47c1eb9: function(arg0) {
            const ret = getObject(arg0).pressure;
            return ret;
        },
        __wbg_preventDefault_af59afb0f0a02e20: function(arg0) {
            getObject(arg0).preventDefault();
        },
        __wbg_printHtml_20b716793858f5d6: function() { return handleError(function (arg0, arg1) {
            const ret = printHtml(getStringFromWasm0(arg0, arg1));
            return ret;
        }, arguments); },
        __wbg_printPdf_f00ffe04c5c16d12: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = printPdf(getArrayU8FromWasm0(arg0, arg1), getStringFromWasm0(arg2, arg3));
            return ret;
        }, arguments); },
        __wbg_printRgbaPages_0feda30bbfb3f814: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5) {
            const ret = printRgbaPages(getObject(arg0), getObject(arg1), getStringFromWasm0(arg2, arg3), getStringFromWasm0(arg4, arg5));
            return ret;
        }, arguments); },
        __wbg_probeWebGpuCanvas_5cbcd2b1c7564e4b: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            const ret = probeWebGpuCanvas(getObject(arg0), getObject(arg1), arg2 >>> 0, arg3 >>> 0, arg4 !== 0, arg5 !== 0);
            return addHeapObject(ret);
        },
        __wbg_prototype_acb91cbd2ceb8ee9: function() {
            const ret = ResizeObserverEntry.prototype;
            return addHeapObject(ret);
        },
        __wbg_prototypesetcall_bc27214492979395: function(arg0, arg1, arg2) {
            Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), getObject(arg2));
        },
        __wbg_pushErrorScope_7f6664c5b28310a2: function(arg0, arg1) {
            getObject(arg0).pushErrorScope(getObject(arg1));
        },
        __wbg_pushGroupScope_896f9de5e02efbcb: function(arg0) {
            const ret = pushGroupScope(getObject(arg0));
            return ret;
        },
        __wbg_pushScopes_f3f2b009be3c3187: function(arg0) {
            pushScopes(getObject(arg0));
        },
        __wbg_pushUrl_7ade6a559976d4f1: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = pushUrl(getStringFromWasm0(arg1, arg2));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_push_2baf45db356cf468: function(arg0, arg1) {
            const ret = getObject(arg0).push(getObject(arg1));
            return ret;
        },
        __wbg_putRgbaStrip_63a247ae7c89dc59: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7) {
            const ret = putRgbaStrip(getObject(arg0), getObject(arg1), getArrayU8FromWasm0(arg2, arg3), arg4 >>> 0, arg5 >>> 0, arg6 >>> 0, arg7 >>> 0);
            return ret;
        }, arguments); },
        __wbg_querySelector_ecbc2550705b235f: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).querySelector(getStringFromWasm0(arg1, arg2));
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        }, arguments); },
        __wbg_queueMicrotask_9833f9a49df95a49: function(arg0) {
            const ret = getObject(arg0).queueMicrotask;
            return addHeapObject(ret);
        },
        __wbg_queueMicrotask_a72f977e97f23c5f: function(arg0) {
            queueMicrotask(getObject(arg0));
        },
        __wbg_queueMicrotask_fdc081968db386e0: function(arg0, arg1) {
            getObject(arg0).queueMicrotask(getObject(arg1));
        },
        __wbg_queueWriteTexture_3bb47fa6abc3805c: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11, arg12, arg13, arg14, arg15) {
            queueWriteTexture(getObject(arg0), getObject(arg1), arg2 >>> 0, arg3 >>> 0, arg4 >>> 0, arg5 >>> 0, getObject(arg6), getObject(arg7), arg8, arg9 !== 0, arg10 >>> 0, arg11 !== 0, arg12 >>> 0, arg13 >>> 0, arg14 >>> 0, arg15 >>> 0);
        },
        __wbg_queue_d9533fd0098bddfb: function(arg0) {
            const ret = getObject(arg0).queue;
            return addHeapObject(ret);
        },
        __wbg_rangeReady_4e8e30f276cd3f2d: function(arg0, arg1, arg2, arg3) {
            const ret = rangeReady(getObject(arg0), getObject(arg1), arg2 >>> 0, arg3 >>> 0);
            return ret;
        },
        __wbg_rasterizeBatch_c5aaa76cd1c68608: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11) {
            const ret = rasterizeBatch(getStringFromWasm0(arg1, arg2), arg3 !== 0, getStringFromWasm0(arg4, arg5), getStringFromWasm0(arg6, arg7), getArrayU32FromWasm0(arg8, arg9), getArrayF64FromWasm0(arg10, arg11));
            const ptr1 = passArray8ToWasm0(ret, wasm.__wbindgen_export);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_rasterize_c6130fca817e74b0: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8) {
            const ret = rasterize(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4), arg5 !== 0, getStringFromWasm0(arg6, arg7), arg8);
            const ptr1 = passArray8ToWasm0(ret, wasm.__wbindgen_export);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_readBitmapRgba_7a6d085ae332e1a9: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = readBitmapRgba(arg0 >>> 0, arg1 >>> 0, arg2 >>> 0);
            return addHeapObject(ret);
        }, arguments); },
        __wbg_readClipboard_4284579703c0977c: function(arg0, arg1, arg2) {
            const ret = readClipboard(arg0 !== 0, arg1 !== 0, arg2 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_readPickedFileRange_36eb6279d0e90545: function(arg0, arg1, arg2) {
            const ret = readPickedFileRange(arg0 >>> 0, arg1, arg2);
            return addHeapObject(ret);
        },
        __wbg_readPickedFile_bb902bade9ce9c76: function(arg0) {
            const ret = readPickedFile(arg0 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_readWebFile_76fd455089aed8b9: function(arg0, arg1) {
            const ret = readWebFile(arg0 >>> 0, arg1 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_read_2a943774344c9728: function(arg0) {
            const ret = getObject(arg0).read();
            return addHeapObject(ret);
        },
        __wbg_reason_3fab433d7108efe4: function(arg0, arg1) {
            const ret = getObject(arg1).reason;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_reject_1548d2ad77237dc9: function(arg0) {
            const ret = Promise.reject(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_releasePickedFile_9a285ca7ec881ad5: function(arg0) {
            releasePickedFile(arg0 >>> 0);
        },
        __wbg_releaseWebFile_0304e71e12199434: function(arg0) {
            releaseWebFile(arg0 >>> 0);
        },
        __wbg_removeAttribute_2f2700a6f933a6be: function() { return handleError(function (arg0, arg1, arg2) {
            getObject(arg0).removeAttribute(getStringFromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_removeEventListener_6e68185345978771: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            getObject(arg0).removeEventListener(getStringFromWasm0(arg1, arg2), getObject(arg3));
        }, arguments); },
        __wbg_removeItem_f7b602722ed566dd: function() { return handleError(function (arg0, arg1, arg2) {
            getObject(arg0).removeItem(getStringFromWasm0(arg1, arg2));
        }, arguments); },
        __wbg_removeListener_e7261bf1b79d5692: function() { return handleError(function (arg0, arg1) {
            getObject(arg0).removeListener(getObject(arg1));
        }, arguments); },
        __wbg_removeOwnedCanvas_40c90e219126a75c: function(arg0, arg1) {
            removeOwnedCanvas(getObject(arg0), getObject(arg1));
        },
        __wbg_removeProperty_13c9429e04312477: function() { return handleError(function (arg0, arg1, arg2, arg3) {
            const ret = getObject(arg1).removeProperty(getStringFromWasm0(arg2, arg3));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_remove_9a5288388316028c: function(arg0) {
            getObject(arg0).remove();
        },
        __wbg_repeat_8e70ccf8a9875d04: function(arg0) {
            const ret = getObject(arg0).repeat;
            return ret;
        },
        __wbg_replaceState_8814bbf1e44e1990: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5) {
            getObject(arg0).replaceState(getObject(arg1), getStringFromWasm0(arg2, arg3), arg4 === 0 ? undefined : getStringFromWasm0(arg4, arg5));
        }, arguments); },
        __wbg_replaceUrl_0edf9214b4001f09: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = replaceUrl(getStringFromWasm0(arg1, arg2));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_replayMissed_963058bd35562560: function(arg0) {
            const ret = replayMissed(getObject(arg0));
            return ret;
        },
        __wbg_requestAdapter_05a67b93238b009e: function(arg0, arg1) {
            const ret = getObject(arg0).requestAdapter(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_requestDevice_54d3cd9d71317494: function(arg0, arg1) {
            const ret = getObject(arg0).requestDevice(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_requestFullscreen_4eb8242c77c753fd: function() { return handleError(function (arg0) {
            getObject(arg0).requestFullscreen();
        }, arguments); },
        __wbg_requestPointerLock_63e88a675a0c6396: function(arg0) {
            requestPointerLock(getObject(arg0));
        },
        __wbg_resolveLink_115ee657591a0db6: function() { return handleError(function (arg0, arg1) {
            const ret = resolveLink(getStringFromWasm0(arg0, arg1));
            return addHeapObject(ret);
        }, arguments); },
        __wbg_resolveUrl_2ce132e8175ae09d: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = resolveUrl(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_resolve_0076e10020304ede: function(arg0) {
            const ret = Promise.resolve(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_restoreGpu_7d113218eafd0f61: function(arg0) {
            restoreGpu(getObject(arg0));
        },
        __wbg_revokeUrl_79a1e975065167a6: function(arg0, arg1) {
            revokeUrl(getStringFromWasm0(arg0, arg1));
        },
        __wbg_scheduleA11yIdle_3d624258a90253e3: function(arg0, arg1, arg2) {
            scheduleA11yIdle(getObject(arg0), arg1 >>> 0, arg2 >>> 0);
        },
        __wbg_scheduleA11y_c44c98d8001f46d3: function(arg0, arg1, arg2) {
            scheduleA11y(getObject(arg0), arg1 >>> 0, arg2 >>> 0);
        },
        __wbg_scheduleIdleTask_9c7906c71dff73b9: function(arg0, arg1, arg2) {
            const ret = scheduleIdleTask(getObject(arg0), arg1 >>> 0, arg2 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_scheduleTouchHoldConfirm_4e432dbaca04ba1d: function(arg0, arg1) {
            scheduleTouchHoldConfirm(getObject(arg0), arg1 >>> 0);
        },
        __wbg_search_c401c3a62c560ce7: function(arg0, arg1) {
            const ret = getObject(arg1).search;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_setAttribute_9e7d603908f63705: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).setAttribute(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        }, arguments); },
        __wbg_setBindGroup_48fecede2902062f: function(arg0, arg1, arg2) {
            getObject(arg0).setBindGroup(arg1 >>> 0, getObject(arg2));
        },
        __wbg_setBindGroup_69d6c98b54518663: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            getObject(arg0).setBindGroup(arg1 >>> 0, getObject(arg2), getObject(arg3), arg4 >>> 0, arg5 >>> 0);
        },
        __wbg_setConfirmLeave_4ab64f246bd89770: function(arg0, arg1) {
            setConfirmLeave(getObject(arg0), arg1 !== 0);
        },
        __wbg_setCursor_8b30347408ad2742: function(arg0, arg1, arg2) {
            setCursor(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_setFullScreen_8c62fe9bee48769e: function(arg0, arg1) {
            setFullScreen(getObject(arg0), arg1 !== 0);
        },
        __wbg_setItem_c5fb0966b484ecd3: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).setItem(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        }, arguments); },
        __wbg_setPipeline_f16a7b9723ab2d48: function(arg0, arg1) {
            getObject(arg0).setPipeline(getObject(arg1));
        },
        __wbg_setPointerCapture_a53e23b7bccef290: function() { return handleError(function (arg0, arg1) {
            getObject(arg0).setPointerCapture(arg1);
        }, arguments); },
        __wbg_setProperty_097bc3d55ce44513: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).setProperty(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        }, arguments); },
        __wbg_setProperty_9698819e0279bf34: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5, arg6) {
            getObject(arg0).setProperty(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4), getStringFromWasm0(arg5, arg6));
        }, arguments); },
        __wbg_setScissorRect_bd04a80722b7aca0: function(arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).setScissorRect(arg1 >>> 0, arg2 >>> 0, arg3 >>> 0, arg4 >>> 0);
        },
        __wbg_setTimeout_db7bbc18a17e152a: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = getObject(arg0).setTimeout(getObject(arg1), arg2);
            return ret;
        }, arguments); },
        __wbg_setVertexBuffer_ffa4da791d1474ed: function(arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).setVertexBuffer(arg1 >>> 0, getObject(arg2), arg3, arg4);
        },
        __wbg_setViewport_5ab809313f9b1c85: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6) {
            getObject(arg0).setViewport(arg1, arg2, arg3, arg4, arg5, arg6);
        },
        __wbg_set_145a351398b48c65: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = Reflect.set(getObject(arg0), getObject(arg1), getObject(arg2));
            return ret;
        }, arguments); },
        __wbg_set_575d3ddb70fe831d: function(arg0, arg1, arg2) {
            getObject(arg0).set(getArrayU8FromWasm0(arg1, arg2));
        },
        __wbg_set_af5932e3f78b5648: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4) {
            getObject(arg0).set(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        }, arguments); },
        __wbg_set_bea140a88be9b277: function(arg0, arg1, arg2) {
            getObject(arg0)[arg1 >>> 0] = takeObject(arg2);
        },
        __wbg_set_body_1fb0f1008bfc7df6: function(arg0, arg1) {
            getObject(arg0).body = getObject(arg1);
        },
        __wbg_set_box_921bf38648f10dfe: function(arg0, arg1) {
            getObject(arg0).box = __wbindgen_enum_ResizeObserverBoxOptions[arg1];
        },
        __wbg_set_credentials_e0dcce31ca532b7d: function(arg0, arg1) {
            getObject(arg0).credentials = __wbindgen_enum_RequestCredentials[arg1];
        },
        __wbg_set_cssText_e5203348a68521e9: function(arg0, arg1, arg2) {
            getObject(arg0).cssText = getStringFromWasm0(arg1, arg2);
        },
        __wbg_set_hash_12142688fd53f60c: function() { return handleError(function (arg0, arg1, arg2) {
            getObject(arg0).hash = getStringFromWasm0(arg1, arg2);
        }, arguments); },
        __wbg_set_headers_40ad33dcf016613f: function(arg0, arg1) {
            getObject(arg0).headers = getObject(arg1);
        },
        __wbg_set_height_c9789c1c77eaedff: function(arg0, arg1) {
            getObject(arg0).height = arg1 >>> 0;
        },
        __wbg_set_height_fde391767df1ce27: function(arg0, arg1) {
            getObject(arg0).height = arg1 >>> 0;
        },
        __wbg_set_imageSmoothingEnabled_eb22252b69819404: function(arg0, arg1) {
            getObject(arg0).imageSmoothingEnabled = arg1 !== 0;
        },
        __wbg_set_method_dcb32343247ec427: function(arg0, arg1, arg2) {
            getObject(arg0).method = getStringFromWasm0(arg1, arg2);
        },
        __wbg_set_redirect_cc128ab2411da334: function(arg0, arg1) {
            getObject(arg0).redirect = __wbindgen_enum_RequestRedirect[arg1];
        },
        __wbg_set_signal_2dbd377604627f26: function(arg0, arg1) {
            getObject(arg0).signal = getObject(arg1);
        },
        __wbg_set_textContent_6d6fc559f198055f: function(arg0, arg1, arg2) {
            getObject(arg0).textContent = arg1 === 0 ? undefined : getStringFromWasm0(arg1, arg2);
        },
        __wbg_set_title_26e2c1657f5010ca: function(arg0, arg1, arg2) {
            getObject(arg0).title = getStringFromWasm0(arg1, arg2);
        },
        __wbg_set_width_0ca908d167690992: function(arg0, arg1) {
            getObject(arg0).width = arg1 >>> 0;
        },
        __wbg_set_width_b0e1267db4b196b5: function(arg0, arg1) {
            getObject(arg0).width = arg1 >>> 0;
        },
        __wbg_settleGroupScopes_382f090943c47321: function(arg0) {
            const ret = settleGroupScopes(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_settle_34467361b569889d: function(arg0) {
            const ret = settle(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_shadowRoot_1e2b60ee336536cc: function(arg0) {
            const ret = getObject(arg0).shadowRoot;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_shiftKey_be6d5295ee392b33: function(arg0) {
            const ret = getObject(arg0).shiftKey;
            return ret;
        },
        __wbg_shiftKey_ecdc496db72e8a50: function(arg0) {
            const ret = getObject(arg0).shiftKey;
            return ret;
        },
        __wbg_showMenu_4d054c5c8f1a9482: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6) {
            showMenu(getObject(arg0), getStringFromWasm0(arg1, arg2), arg3, arg4, arg5, arg6 !== 0);
        },
        __wbg_signal_e5a49a2d9c65b7f6: function(arg0) {
            const ret = getObject(arg0).signal;
            return addHeapObject(ret);
        },
        __wbg_state_3c9c898078a3a8f9: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).state;
            return addHeapObject(ret);
        }, arguments); },
        __wbg_static_accessor_GLOBAL_266715b9d96ba635: function() {
            const ret = typeof global === 'undefined' ? null : global;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_static_accessor_GLOBAL_THIS_10fb7dc1ae063179: function() {
            const ret = typeof globalThis === 'undefined' ? null : globalThis;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_static_accessor_MODULE_URL_e926133743ec3029: function(arg0) {
            const ret = import.meta.url;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_static_accessor_SELF_0b583911f537483a: function() {
            const ret = typeof self === 'undefined' ? null : self;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_static_accessor_WINDOW_d7f903d1508cbdc4: function() {
            const ret = typeof window === 'undefined' ? null : window;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_status_ce0a98d3c57125f3: function(arg0) {
            const ret = getObject(arg0).status;
            return ret;
        },
        __wbg_styleInlineCanvas_e7ddd9439341d3f5: function(arg0, arg1, arg2) {
            styleInlineCanvas(getObject(arg0), arg1, arg2 !== 0);
        },
        __wbg_style_4bce24230e493a7c: function(arg0) {
            const ret = getObject(arg0).style;
            return addHeapObject(ret);
        },
        __wbg_subarray_002b94d5e13d1411: function(arg0, arg1, arg2) {
            const ret = getObject(arg0).subarray(arg1 >>> 0, arg2 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_submit_0f5be7370c8f851f: function(arg0, arg1) {
            getObject(arg0).submit(getObject(arg1));
        },
        __wbg_syncA11y_f976661038f2f696: function(arg0, arg1, arg2) {
            syncA11y(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_syncAutoscroll_0e561f71f2b394a1: function(arg0, arg1) {
            syncAutoscroll(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncCaret_dedb25f4f58300d8: function(arg0, arg1, arg2, arg3, arg4) {
            syncCaret(getObject(arg0), arg1, arg2, arg3, arg4);
        },
        __wbg_syncClickThrough_98c5221f67e7a8dc: function(arg0, arg1, arg2, arg3) {
            syncClickThrough(getObject(arg0), arg1 !== 0, getArrayF32FromWasm0(arg2, arg3));
        },
        __wbg_syncCopy_639f01b67667bb39: function(arg0, arg1, arg2) {
            syncCopy(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_syncDropClaimed_851bf840eee40fbe: function(arg0, arg1) {
            syncDropClaimed(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncDrop_0a68fc9fa43a7516: function(arg0, arg1, arg2) {
            syncDrop(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_syncFamilies_319ebe19fce99867: function(arg0, arg1, arg2, arg3, arg4) {
            syncFamilies(getObject(arg0), getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
        },
        __wbg_syncFieldCopy_4e6d5002c504a638: function(arg0, arg1, arg2) {
            syncFieldCopy(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_syncGesture_9aab2862d14bea6d: function(arg0, arg1) {
            syncGesture(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncInhibitShortcuts_0a5f41f8e792698f: function(arg0, arg1) {
            syncInhibitShortcuts(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncKeepAwake_7d5c6636bd50452b: function(arg0, arg1) {
            syncKeepAwake(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncKey_6a2f99200e321c75: function(arg0, arg1) {
            syncKey(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncLocation_1e931f3dec849ec4: function(arg0) {
            const ret = syncLocation();
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_syncMediaKeys_e677d757136b4ebd: function(arg0, arg1) {
            syncMediaKeys(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncNativeViews_2b35dbf9cf3f4d60: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9) {
            syncNativeViews(getObject(arg0), arg1, arg2 !== 0, getArrayF64FromWasm0(arg3, arg4), getStringFromWasm0(arg5, arg6), arg7 !== 0, getStringFromWasm0(arg8, arg9));
        },
        __wbg_syncPage_255216731e11b39b: function(arg0, arg1, arg2) {
            syncPage(getObject(arg0), arg1, arg2 !== 0);
        },
        __wbg_syncRuneFocus_efc5d482f60b8b29: function(arg0, arg1) {
            syncRuneFocus(getObject(arg0), arg1 !== 0);
        },
        __wbg_syncScrollX_98912b212823c8fa: function(arg0, arg1, arg2, arg3, arg4) {
            syncScrollX(getObject(arg0), getStringFromWasm0(arg1, arg2), arg3, arg4 !== 0);
        },
        __wbg_syncSecondary_dc89068317fd9f3f: function(arg0, arg1, arg2) {
            syncSecondary(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_syncTabExit_09ad5ec7a59d4511: function(arg0) {
            syncTabExit(getObject(arg0));
        },
        __wbg_syncTouchHandles_494e74efcabd649f: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9) {
            syncTouchHandles(getObject(arg0), arg1 !== 0, arg2, arg3, arg4, arg5 !== 0, arg6, arg7, arg8, arg9 !== 0);
        },
        __wbg_syncVisualViewport_23994c758a24e8bf: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            syncVisualViewport(getObject(arg0), arg1, arg2, arg3, arg4 !== 0, arg5 !== 0);
        },
        __wbg_syncWebImages_57811abfc22b8374: function(arg0, arg1, arg2) {
            syncWebImages(getObject(arg0), getStringFromWasm0(arg1, arg2));
        },
        __wbg_syncWheel_54c9e9eea0145797: function(arg0, arg1) {
            syncWheel(getObject(arg0), arg1 !== 0);
        },
        __wbg_sync_ccfcca08740032c7: function(arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7, arg8, arg9, arg10, arg11, arg12, arg13, arg14, arg15, arg16, arg17, arg18, arg19, arg20, arg21, arg22, arg23, arg24, arg25, arg26, arg27, arg28, arg29, arg30) {
            sync(getObject(arg0), getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4), arg5 >>> 0, arg6 >>> 0, arg7 >>> 0, arg8 !== 0, arg9 !== 0, getStringFromWasm0(arg10, arg11), getStringFromWasm0(arg12, arg13), getStringFromWasm0(arg14, arg15), arg16 !== 0, getStringFromWasm0(arg17, arg18), getStringFromWasm0(arg19, arg20), getStringFromWasm0(arg21, arg22), arg23 !== 0, getStringFromWasm0(arg24, arg25), getStringFromWasm0(arg26, arg27), getStringFromWasm0(arg28, arg29), arg30 !== 0);
        },
        __wbg_systemHourCycle_9aa9a204f3dc839f: function(arg0) {
            const ret = systemHourCycle();
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_takePointerTelemetry_e287bc446c8c80f3: function(arg0, arg1, arg2, arg3) {
            const ret = takePointerTelemetry(getObject(arg0), arg1 !== 0, getArrayF64FromWasm0(arg2, arg3));
            return ret;
        },
        __wbg_takeTouchTelemetry_0aa1f30c3d33fa0e: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = takeTouchTelemetry(getObject(arg0), arg1, getArrayF64FromWasm0(arg2, arg3), arg4);
            return ret;
        },
        __wbg_takeWebGesture_1b26513f25076211: function(arg0, arg1, arg2) {
            const ret = takeWebGesture(getObject(arg0), getArrayF64FromWasm0(arg1, arg2));
            return ret;
        },
        __wbg_takeWheelMeta_8bf82cfbeeb35a57: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = takeWheelMeta(getObject(arg0), arg1, arg2, getArrayF64FromWasm0(arg3, arg4));
            return ret;
        },
        __wbg_text_ff3f476b3d6b1246: function() { return handleError(function (arg0) {
            const ret = getObject(arg0).text();
            return addHeapObject(ret);
        }, arguments); },
        __wbg_then_c949d5a25a4e78f8: function(arg0, arg1, arg2) {
            const ret = getObject(arg0).then(getObject(arg1), getObject(arg2));
            return addHeapObject(ret);
        },
        __wbg_then_e71170d78fcf8954: function(arg0, arg1) {
            const ret = getObject(arg0).then(getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_title_33dcb94229a86005: function(arg0, arg1) {
            const ret = getObject(arg1).title;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_toggleFullScreen_846ec8ca408b4e90: function(arg0) {
            toggleFullScreen(getObject(arg0));
        },
        __wbg_top_ff4627294d2cdeb8: function(arg0) {
            const ret = getObject(arg0).top;
            return ret;
        },
        __wbg_unconfigureWebGpuCanvas_443071fbc6233718: function(arg0) {
            const ret = unconfigureWebGpuCanvas(getObject(arg0));
            return ret;
        },
        __wbg_unconfigure_ce47d5c322d6d5de: function() { return handleError(function (arg0) {
            getObject(arg0).unconfigure();
        }, arguments); },
        __wbg_unmap_11e529f792b3ea1a: function(arg0) {
            getObject(arg0).unmap();
        },
        __wbg_unobserve_dacc4f2ae056f6c2: function(arg0, arg1) {
            getObject(arg0).unobserve(getObject(arg1));
        },
        __wbg_uploadGlRects_83625138d3ccaebc: function() { return handleError(function (arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7) {
            const ret = uploadGlRects(getObject(arg0), getArrayU8FromWasm0(arg1, arg2), arg3 >>> 0, arg4 >>> 0, getArrayU32FromWasm0(arg5, arg6), arg7 !== 0);
            return ret;
        }, arguments); },
        __wbg_userAgentData_e0644fd4b8f5ed36: function(arg0) {
            const ret = getObject(arg0).userAgentData;
            return isLikeNone(ret) ? 0 : addHeapObject(ret);
        },
        __wbg_userAgent_cde4c65cc98db425: function() { return handleError(function (arg0, arg1) {
            const ret = getObject(arg1).userAgent;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        }, arguments); },
        __wbg_value_f3c585ee8f5ba40c: function(arg0) {
            const ret = getObject(arg0).value;
            return addHeapObject(ret);
        },
        __wbg_vendor_340fca1a14c3c1f3: function(arg0, arg1) {
            const ret = getObject(arg1).vendor;
            const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_viewport_40277e7f750fd894: function(arg0, arg1, arg2) {
            const ret = viewport(getObject(arg0), getObject(arg1), arg2 !== 0);
            return addHeapObject(ret);
        },
        __wbg_visibilityState_e95a61b3dcd3d0e9: function(arg0) {
            const ret = getObject(arg0).visibilityState;
            return (__wbindgen_enum_VisibilityState.indexOf(ret) + 1 || 3) - 1;
        },
        __wbg_warn_13abc63e0d4b3527: function(arg0) {
            console.warn(getObject(arg0));
        },
        __wbg_warn_b083f6aa089f2e7c: function(arg0, arg1) {
            console.warn(getObject(arg0), getObject(arg1));
        },
        __wbg_watchDocumentFonts_1bd14ac692d1ee27: function(arg0) {
            const ret = watchDocumentFonts(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_watchGpu_3f73ea73b1f63a93: function(arg0, arg1, arg2, arg3) {
            const ret = watchGpu(getObject(arg0), getObject(arg1), getObject(arg2), arg3 !== 0);
            return addHeapObject(ret);
        },
        __wbg_watchLocation_5174de82362dfc44: function(arg0) {
            const ret = watchLocation(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_watchServiceWorkerUpdate_797f0d8a3e36a97c: function(arg0) {
            const ret = watchServiceWorkerUpdate(getObject(arg0));
            return addHeapObject(ret);
        },
        __wbg_watchWebglContext_c38fbeb1181f94c8: function(arg0, arg1, arg2, arg3) {
            const ret = watchWebglContext(getObject(arg0), arg1 !== 0, getObject(arg2), getObject(arg3));
            return addHeapObject(ret);
        },
        __wbg_webFile_568e3b6776906a4b: function(arg0) {
            const ret = webFile(arg0 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_webglWatchLost_55f7d4e769903c23: function(arg0) {
            const ret = webglWatchLost(getObject(arg0));
            return ret;
        },
        __wbg_width_3d0dce3d9892e35e: function(arg0) {
            const ret = getObject(arg0).width;
            return ret;
        },
        __wbg_width_7a1b335e4a553dc3: function(arg0) {
            const ret = getObject(arg0).width;
            return ret;
        },
        __wbg_width_bf3733dbc880874d: function(arg0) {
            const ret = getObject(arg0).width;
            return ret;
        },
        __wbg_width_d5e379bde85b6eaa: function(arg0) {
            const ret = getObject(arg0).width;
            return ret;
        },
        __wbg_width_f3500edb83ce7ce0: function(arg0) {
            const ret = getObject(arg0).width;
            return ret;
        },
        __wbg_wordBounds_118ccf0fa689db93: function(arg0, arg1, arg2, arg3, arg4) {
            const ret = wordBounds(getStringFromWasm0(arg1, arg2), getStringFromWasm0(arg3, arg4));
            const ptr1 = passArray32ToWasm0(ret, wasm.__wbindgen_export);
            const len1 = WASM_VECTOR_LEN;
            getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
            getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
        },
        __wbg_writeBuffer_776c560ad210232d: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            getObject(arg0).writeBuffer(getObject(arg1), arg2, getObject(arg3), arg4, arg5);
        },
        __wbg_writeClipboardImage_439596259a8fc262: function(arg0, arg1, arg2) {
            const ret = writeClipboardImage(getObject(arg0), getObject(arg1), arg2 >>> 0);
            return addHeapObject(ret);
        },
        __wbg_writeClipboard_e5a04e6647d0c46b: function(arg0, arg1, arg2, arg3, arg4, arg5) {
            const ret = writeClipboard(getStringFromWasm0(arg0, arg1), getStringFromWasm0(arg2, arg3), getArrayU8FromWasm0(arg4, arg5));
            return addHeapObject(ret);
        },
        __wbg_writePickedFile_25ebd7678105e9d3: function(arg0, arg1) {
            const ret = writePickedFile(arg0 >>> 0, getObject(arg1));
            return addHeapObject(ret);
        },
        __wbg_writeText_79a2b37e525e9424: function(arg0, arg1, arg2) {
            const ret = getObject(arg0).writeText(getStringFromWasm0(arg1, arg2));
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000001: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Boolean], shim_idx: 1755, ret: Externref, inner_ret: Some(Externref) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_7700);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Boolean], shim_idx: 484, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_2494);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000003: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Externref], shim_idx: 4346, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_31329);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000004: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Externref], shim_idx: 4811, ret: Result(Unit), inner_ret: Some(Result(Unit)) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_36632);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000005: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("Array<any>"), NamedExternref("ResizeObserver")], shim_idx: 4536, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33592);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000006: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("Array<any>")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000007: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("Event")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591_14);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000008: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("FocusEvent")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591_15);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000009: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("KeyboardEvent")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591_16);
            return addHeapObject(ret);
        },
        __wbindgen_generic_000000000000000a: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("PageTransitionEvent")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591_17);
            return addHeapObject(ret);
        },
        __wbindgen_generic_000000000000000b: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("PointerEvent")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591_18);
            return addHeapObject(ret);
        },
        __wbindgen_generic_000000000000000c: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("WheelEvent")], shim_idx: 4535, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33591_19);
            return addHeapObject(ret);
        },
        __wbindgen_generic_000000000000000d: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [String, Boolean], shim_idx: 481, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_2496);
            return addHeapObject(ret);
        },
        __wbindgen_generic_000000000000000e: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [String, F32, F32, F32], shim_idx: 483, ret: Vector(U32), inner_ret: Some(Vector(U32)) }, mutable: false }) -> Externref`.
            const ret = makeClosure(arg0, arg1, __wasm_bindgen_func_elem_2497);
            return addHeapObject(ret);
        },
        __wbindgen_generic_000000000000000f: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [String, String], shim_idx: 485, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_2495);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000010: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [String], shim_idx: 1754, ret: Boolean, inner_ret: Some(Boolean) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_7701);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000011: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [String], shim_idx: 482, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_2493);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000012: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [U8, U32, F32, F32], shim_idx: 486, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_2498);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000013: function(arg0, arg1) {
            // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [], shim_idx: 4667, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
            const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_33810);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000014: function(arg0) {
            // Cast intrinsic for `F64 -> Externref`.
            const ret = arg0;
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000015: function(arg0, arg1) {
            // Cast intrinsic for `Ref(Slice(U32)) -> NamedExternref("Uint32Array")`.
            const ret = getArrayU32FromWasm0(arg0, arg1);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000016: function(arg0, arg1) {
            // Cast intrinsic for `Ref(Slice(U8)) -> NamedExternref("Uint8Array")`.
            const ret = getArrayU8FromWasm0(arg0, arg1);
            return addHeapObject(ret);
        },
        __wbindgen_generic_0000000000000017: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return addHeapObject(ret);
        },
        __wbindgen_object_clone_ref: function(arg0) {
            const ret = getObject(arg0);
            return addHeapObject(ret);
        },
        __wbindgen_object_drop_ref: function(arg0) {
            takeObject(arg0);
        },
    };
    return {
        __proto__: null,
        "./ryeos_rune_bg.js": import0,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/cpu_canvas_gl.js": import1,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/cpu_canvas.js": import2,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/platform.js": import3,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/platform.js": import4,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/platform.js": import5,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/health.js": import6,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/platform.js": import7,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/health.js": import8,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/bridge.js": import9,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/bridge.js": import10,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/bridge.js": import11,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/bridge.js": import12,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/platform.js": import13,
        "./snippets/rune-bcdf3621eaa7cec8/src/platform/web/pipelines.js": import14,
        "./snippets/rune-text-3b942e9dab7e9790/src/segmenter/web.js": import15,
        "./snippets/rune-text-raster-d0ea3afe13fe1fbc/src/raster/browser_platform.js": import16,
        "./snippets/rune-image-290a1f3643548f35/src/from_url.js": import17,
    };
}

function __wasm_bindgen_func_elem_33810(arg0, arg1) {
    wasm.__wasm_bindgen_func_elem_33810(arg0, arg1);
}

function __wasm_bindgen_func_elem_2494(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_2494(arg0, arg1, arg2);
}

function __wasm_bindgen_func_elem_31329(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_31329(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591_14(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591_14(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591_15(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591_15(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591_16(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591_16(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591_17(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591_17(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591_18(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591_18(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_33591_19(arg0, arg1, arg2) {
    wasm.__wasm_bindgen_func_elem_33591_19(arg0, arg1, addHeapObject(arg2));
}

function __wasm_bindgen_func_elem_7700(arg0, arg1, arg2) {
    const ret = wasm.__wasm_bindgen_func_elem_7700(arg0, arg1, arg2);
    return takeObject(ret);
}

function __wasm_bindgen_func_elem_36638(arg0, arg1, arg2, arg3) {
    wasm.__wasm_bindgen_func_elem_36638(arg0, arg1, addHeapObject(arg2), addHeapObject(arg3));
}

function __wasm_bindgen_func_elem_36632(arg0, arg1, arg2) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        wasm.__wasm_bindgen_func_elem_36632(retptr, arg0, arg1, addHeapObject(arg2));
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        if (r1) {
            throw takeObject(r0);
        }
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

function __wasm_bindgen_func_elem_33592(arg0, arg1, arg2, arg3) {
    wasm.__wasm_bindgen_func_elem_33592(arg0, arg1, addHeapObject(arg2), addHeapObject(arg3));
}

function __wasm_bindgen_func_elem_2493(arg0, arg1, arg2) {
    const ptr0 = passStringToWasm0(arg2, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len0 = WASM_VECTOR_LEN;
    wasm.__wasm_bindgen_func_elem_2493(arg0, arg1, ptr0, len0);
}

function __wasm_bindgen_func_elem_7701(arg0, arg1, arg2) {
    const ptr0 = passStringToWasm0(arg2, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len0 = WASM_VECTOR_LEN;
    const ret = wasm.__wasm_bindgen_func_elem_7701(arg0, arg1, ptr0, len0);
    return ret !== 0;
}

function __wasm_bindgen_func_elem_2496(arg0, arg1, arg2, arg3) {
    const ptr0 = passStringToWasm0(arg2, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len0 = WASM_VECTOR_LEN;
    wasm.__wasm_bindgen_func_elem_2496(arg0, arg1, ptr0, len0, arg3);
}

function __wasm_bindgen_func_elem_2495(arg0, arg1, arg2, arg3) {
    const ptr0 = passStringToWasm0(arg2, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len0 = WASM_VECTOR_LEN;
    const ptr1 = passStringToWasm0(arg3, wasm.__wbindgen_export, wasm.__wbindgen_export2);
    const len1 = WASM_VECTOR_LEN;
    wasm.__wasm_bindgen_func_elem_2495(arg0, arg1, ptr0, len0, ptr1, len1);
}

function __wasm_bindgen_func_elem_2497(arg0, arg1, arg2, arg3, arg4, arg5) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
        const ptr0 = passStringToWasm0(arg2, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        wasm.__wasm_bindgen_func_elem_2497(retptr, arg0, arg1, ptr0, len0, arg3, arg4, arg5);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        var v2 = getArrayU32FromWasm0(r0, r1).slice();
        wasm.__wbindgen_export5(r0, r1 * 4, 4);
        return v2;
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

function __wasm_bindgen_func_elem_2498(arg0, arg1, arg2, arg3, arg4, arg5) {
    wasm.__wasm_bindgen_func_elem_2498(arg0, arg1, arg2, arg3, arg4, arg5);
}


const __wbindgen_enum_RequestCredentials = ["omit", "same-origin", "include"];


const __wbindgen_enum_RequestRedirect = ["follow", "error", "manual"];


const __wbindgen_enum_ResizeObserverBoxOptions = ["border-box", "content-box", "device-pixel-content-box"];


const __wbindgen_enum_VisibilityState = ["hidden", "visible"];
const JsIslandHandleFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_jsislandhandle_free(ptr, 1));

function addHeapObject(obj) {
    if (heap_next === heap.length) heap.push(heap.length + 1);
    const idx = heap_next;
    heap_next = heap[idx];

    heap[idx] = obj;
    return idx;
}

const CLOSURE_DTORS = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(state => wasm.__wbindgen_export4(state.a, state.b));

function debugString(val) {
    // primitive types
    const type = typeof val;
    if (type == 'number' || type == 'boolean' || val == null) {
        return  `${val}`;
    }
    if (type == 'string') {
        return `"${val}"`;
    }
    if (type == 'symbol') {
        const description = val.description;
        if (description == null) {
            return 'Symbol';
        } else {
            return `Symbol(${description})`;
        }
    }
    if (type == 'function') {
        const name = val.name;
        if (typeof name == 'string' && name.length > 0) {
            return `Function(${name})`;
        } else {
            return 'Function';
        }
    }
    // objects
    if (Array.isArray(val)) {
        const length = val.length;
        let debug = '[';
        if (length > 0) {
            debug += debugString(val[0]);
        }
        for(let i = 1; i < length; i++) {
            debug += ', ' + debugString(val[i]);
        }
        debug += ']';
        return debug;
    }
    // Test for built-in
    const builtInMatches = /\[object ([^\]]+)\]/.exec(toString.call(val));
    let className;
    if (builtInMatches && builtInMatches.length > 1) {
        className = builtInMatches[1];
    } else {
        // Failed to match the standard '[object ClassName]'
        return toString.call(val);
    }
    if (className == 'Object') {
        // we're a user defined class or Object
        // JSON.stringify avoids problems with cycles, and is generally much
        // easier than looping through ownProperties of `val`.
        try {
            return 'Object(' + JSON.stringify(val) + ')';
        } catch (_) {
            return 'Object';
        }
    }
    // errors
    if (val instanceof Error) {
        return `${val.name}: ${val.message}\n${val.stack}`;
    }
    // TODO we could test for more things here, like `Set`s and `Map`s.
    return className;
}

function dropObject(idx) {
    if (idx < 1028) return;
    heap[idx] = heap_next;
    heap_next = idx;
}

function getArrayF32FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getFloat32ArrayMemory0().subarray(ptr / 4, ptr / 4 + len);
}

function getArrayF64FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getFloat64ArrayMemory0().subarray(ptr / 8, ptr / 8 + len);
}

function getArrayU32FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint32ArrayMemory0().subarray(ptr / 4, ptr / 4 + len);
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

let cachedFloat32ArrayMemory0 = null;
function getFloat32ArrayMemory0() {
    if (cachedFloat32ArrayMemory0 === null || cachedFloat32ArrayMemory0.byteLength === 0) {
        cachedFloat32ArrayMemory0 = new Float32Array(wasm.memory.buffer);
    }
    return cachedFloat32ArrayMemory0;
}

let cachedFloat64ArrayMemory0 = null;
function getFloat64ArrayMemory0() {
    if (cachedFloat64ArrayMemory0 === null || cachedFloat64ArrayMemory0.byteLength === 0) {
        cachedFloat64ArrayMemory0 = new Float64Array(wasm.memory.buffer);
    }
    return cachedFloat64ArrayMemory0;
}

function getStringFromWasm0(ptr, len) {
    return decodeText(ptr >>> 0, len);
}

let cachedUint32ArrayMemory0 = null;
function getUint32ArrayMemory0() {
    if (cachedUint32ArrayMemory0 === null || cachedUint32ArrayMemory0.byteLength === 0) {
        cachedUint32ArrayMemory0 = new Uint32Array(wasm.memory.buffer);
    }
    return cachedUint32ArrayMemory0;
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
        wasm.__wbindgen_export3(addHeapObject(e));
    }
}

let heap = new Array(1024).fill(undefined);
heap.push(undefined, null, true, false);

let heap_next = heap.length;

function isLikeNone(x) {
    return x === undefined || x === null;
}

function makeClosure(arg0, arg1, f) {
    const state = { a: arg0, b: arg1, cnt: 1 };
    const real = (...args) => {

        // First up with a closure we increment the internal reference
        // count. This ensures that the Rust closure environment won't
        // be deallocated while we're invoking it.
        state.cnt++;
        try {
            return f(state.a, state.b, ...args);
        } finally {
            real._wbg_cb_unref();
        }
    };
    real._wbg_cb_unref = () => {
        if (--state.cnt === 0) {
            wasm.__wbindgen_export4(state.a, state.b);
            state.a = 0;
            CLOSURE_DTORS.unregister(state);
        }
    };
    CLOSURE_DTORS.register(real, state, state);
    return real;
}

function makeMutClosure(arg0, arg1, f) {
    const state = { a: arg0, b: arg1, cnt: 1 };
    const real = (...args) => {

        // First up with a closure we increment the internal reference
        // count. This ensures that the Rust closure environment won't
        // be deallocated while we're invoking it.
        state.cnt++;
        const a = state.a;
        state.a = 0;
        try {
            return f(a, state.b, ...args);
        } finally {
            state.a = a;
            real._wbg_cb_unref();
        }
    };
    real._wbg_cb_unref = () => {
        if (--state.cnt === 0) {
            wasm.__wbindgen_export4(state.a, state.b);
            state.a = 0;
            CLOSURE_DTORS.unregister(state);
        }
    };
    CLOSURE_DTORS.register(real, state, state);
    return real;
}

function passArray32ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 4, 4) >>> 0;
    getUint32ArrayMemory0().set(arg, ptr / 4);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passArrayF64ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 8, 8) >>> 0;
    getFloat64ArrayMemory0().set(arg, ptr / 8);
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
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(ptr, len) {
    numBytesDecoded += len;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
        cachedTextDecoder.decode();
        numBytesDecoded = len;
    }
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
    cachedDataViewMemory0 = null;
    cachedFloat32ArrayMemory0 = null;
    cachedFloat64ArrayMemory0 = null;
    cachedUint32ArrayMemory0 = null;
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

    if (module_or_path === undefined) {
        module_or_path = new URL('ryeos_rune_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
