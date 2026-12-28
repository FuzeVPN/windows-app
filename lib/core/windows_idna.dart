// SPDX-License-Identifier: MPL-2.0
import 'dart:ffi';

// Windows SDK, icucommon.h. ICU may return a string even when a label
// violates IDNA. Check both UErrorCode and UIDNAInfo.errors.
final class _IdnaInfo extends Struct {
  @Int16()
  external int size;
  @Uint8()
  external int transitionalDifferent;
  @Uint8()
  external int reserved;
  @Uint32()
  external int errors;
  @Int32()
  external int reserved2;
  @Int32()
  external int reserved3;
}

typedef _LabelNative = Int32 Function(
  Pointer<Void>,
  Pointer<Uint16>,
  Int32,
  Pointer<Uint16>,
  Int32,
  Pointer<_IdnaInfo>,
  Pointer<Int32>,
);
typedef _LabelDart = int Function(
  Pointer<Void>,
  Pointer<Uint16>,
  int,
  Pointer<Uint16>,
  int,
  Pointer<_IdnaInfo>,
  Pointer<Int32>,
);

/// UTS #46 with nontransitional processing. Application rules depend on
/// domain identity, so e.g. ß must not silently become ss.
abstract final class WindowsIdna {
  static final _kernel = DynamicLibrary.open('kernel32.dll');
  static final _allocate = _kernel
      .lookupFunction<
        Pointer<Uint16> Function(Uint32, IntPtr),
        Pointer<Uint16> Function(int, int)
      >('LocalAlloc');
  static final _free = _kernel
      .lookupFunction<
        Pointer<Uint16> Function(Pointer<Uint16>),
        Pointer<Uint16> Function(Pointer<Uint16>)
      >('LocalFree');
  static final _icu = _loadIcu();
  static final _open = _icu
      ?.lookupFunction<
        Pointer<Void> Function(Uint32, Pointer<Int32>),
        Pointer<Void> Function(int, Pointer<Int32>)
      >('uidna_openUTS46');
  static final _close = _icu
      ?.lookupFunction<
        Void Function(Pointer<Void>),
        void Function(Pointer<Void>)
      >('uidna_close');
  static final _ascii = _icu?.lookupFunction<_LabelNative, _LabelDart>(
    'uidna_labelToASCII',
  );
  static final _unicode = _icu?.lookupFunction<_LabelNative, _LabelDart>(
    'uidna_labelToUnicode',
  );

  // Load only the OS copy, including when started from a portable folder.
  static DynamicLibrary? _loadIcu() {
    final directory = _kernel
        .lookupFunction<
          Uint32 Function(Pointer<Uint16>, Uint32),
          int Function(Pointer<Uint16>, int)
        >('GetSystemDirectoryW');
    const capacity = 32768;
    final path = _allocate(0, capacity * sizeOf<Uint16>());
    if (path == nullptr) return null;
    try {
      final count = directory(path, capacity);
      if (count == 0 || count >= capacity) return null;
      final system = String.fromCharCodes(path.asTypedList(count));
      for (final name in ['icu.dll', 'icuuc.dll']) {
        try {
          final lib = DynamicLibrary.open('$system\\$name');
          if ([
            'uidna_openUTS46',
            'uidna_close',
            'uidna_labelToASCII',
            'uidna_labelToUnicode',
          ].every(lib.providesSymbol)) {
            return lib;
          }
          lib.close();
        } on ArgumentError {
          // Older Windows 10 releases have only the common ICU library.
          continue;
        }
      }
      return null;
    } finally {
      _free(path);
    }
  }

  static String? _convert(String label, _LabelDart? convert) {
    const capacity = 256;
    if (convert == null ||
        label.isEmpty ||
        label.length > capacity ||
        label.contains('\x00')) {
      return null;
    }
    // Zero-initialize UIDNAInfo and UErrorCode, followed by two UTF-16 buffers.
    const zeroInit = 0x40;
    final bytes =
        sizeOf<_IdnaInfo>() + sizeOf<Int32>() + 2 * capacity * sizeOf<Uint16>();
    final block = _allocate(zeroInit, bytes);
    if (block == nullptr) return null;
    final info = block.cast<_IdnaInfo>();
    final error = (info + 1).cast<Int32>();
    final input = (error + 1).cast<Uint16>();
    final output = input + capacity;
    Pointer<Void> idna = nullptr;
    try {
      info.ref.size = sizeOf<_IdnaInfo>();
      input.asTypedList(label.length).setAll(0, label.codeUnits);
      // STD3, Bidi, ContextJ, nontransitional ASCII and Unicode, ContextO.
      const options = 2 | 4 | 8 | 0x10 | 0x20 | 0x40;
      idna = _open!(options, error);
      if (idna == nullptr || error.value > 0) return null;
      final count = convert(
        idna,
        input,
        label.length,
        output,
        capacity,
        info,
        error,
      );
      if (error.value > 0 ||
          info.ref.errors != 0 ||
          count <= 0 ||
          count > capacity) {
        return null;
      }
      return String.fromCharCodes(output.asTypedList(count));
    } finally {
      if (idna != nullptr) _close!(idna);
      _free(block);
    }
  }

  static String? decode(String label) => _convert(label, _unicode);

  static String? canonical(String label) {
    // Preserve plain DNS service labels such as _service.
    if (label.codeUnits.every((unit) => unit < 128)) {
      final lower = label.toLowerCase();
      if (!lower.startsWith('xn--')) return lower;
      return _convert(lower, _ascii) == lower ? lower : null;
    }
    return _convert(label, _ascii);
  }
}
