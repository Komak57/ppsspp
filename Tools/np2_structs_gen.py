#!/usr/bin/env python3
# Regenerates, from Core/Net/NPAgents/np2_structs.proto:
#   np2_structs.options          which fields nanopb allocates
#   np2_structs.pb.c / .pb.h     nanopb's structs and descriptors (ext/nanopb's generator)
#   np2_structs_view.h           read-only accessors over those structs
# The .proto is RPCN's own (src/server/stream_extractor), taken from the tag for the protocol
# version RPCNBeta speaks.
#
# Needs the Python protobuf package:  python -m venv venv && venv/bin/pip install protobuf
# Run from the repository root:       venv/bin/python Tools/np2_structs_gen.py
import os, re, subprocess, sys

DIR = os.path.join('Core', 'Net', 'NPAgents')
PROTO = os.path.join(DIR, 'np2_structs.proto')
OPTIONS = os.path.join(DIR, 'np2_structs.options')
VIEW = os.path.join(DIR, 'np2_structs_view.h')
GENERATOR = os.path.join('ext', 'nanopb', 'generator', 'nanopb_generator.py')

SCALARS = {'uint32': 'uint32_t', 'uint64': 'uint64_t', 'int32': 'int32_t', 'int64': 'int64_t', 'bool': 'bool',
           'sint32': 'int32_t', 'sint64': 'int64_t', 'fixed32': 'uint32_t', 'fixed64': 'uint64_t'}
# Messages that only hold a number: flatbuffers had 8 and 16 bit fields, protobuf has not.
WRAPPERS = ('uint8', 'uint16')

package = ''
messages = []  # (name, [(label, type, field)])
message = None
for line in open(PROTO, encoding='utf-8'):
    line = line.split('//')[0].strip()
    m = re.match(r'package\s+([\w.]+)\s*;', line)
    if m:
        package = m.group(1)
    # The brace may be on the next line (GetRoomMemberDataExternalListResponse).
    m = re.match(r'message\s+(\w+)\s*\{?$', line)
    if m:
        message = (m.group(1), [])
        messages.append(message)
        continue
    if line.startswith('}'):
        message = None
        continue
    m = re.match(r'(repeated\s+|optional\s+)?([\w.]+)\s+(\w+)\s*=\s*\d+\s*;', line)
    if m and message:
        message[1].append(((m.group(1) or '').strip(), m.group(2), m.group(3)))

# ---- np2_structs.options ----
# Lists, strings and byte fields are allocated while decoding (and freed by pb_release). Numbers
# and nested messages stay inline, with a has_ flag for the messages.
lines = ['# Written by Tools/np2_structs_gen.py. Do not edit.\n']
for name, fields in messages:
    for label, ftype, fname in fields:
        if label == 'repeated' or ftype in ('string', 'bytes'):
            lines.append('%s.%s.%s type:FT_POINTER\n' % (package, name, fname))
with open(OPTIONS, 'w', encoding='utf-8', newline='\n') as f:
    f.writelines(lines)

# ---- np2_structs_view.h ----
# The generated C structs are plain data. These give them the accessor shape the rest of the
# code was written against (and RPCS3 uses): msg->field(), list->size(), list->Get(i),
# text->c_str(). Each is a small value pointing into the decoded message.
HEAD = """// Written by Tools/np2_structs_gen.py from np2_structs.proto. Do not edit.
#pragma once

#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

#include <pb_decode.h>
#include <pb_encode.h>
#include "np2_structs.pb.h"

namespace np2 {
	struct Bytes {
		const pb_bytes_array_t* p = nullptr;
		explicit operator bool() const { return p != nullptr; }
		const Bytes* operator->() const { return this; }
		uint32_t size() const { return p ? p->size : 0; }
		uint8_t Get(uint32_t i) const { return p->bytes[i]; }
		const uint8_t* data() const { return p ? p->bytes : nullptr; }
		const uint8_t* Data() const { return data(); }
		const uint8_t* begin() const { return data(); }
		const uint8_t* end() const { return data() + size(); }
	};

	struct String {
		const char* p = nullptr;
		explicit operator bool() const { return p != nullptr; }
		const String* operator->() const { return this; }
		const char* c_str() const { return p ? p : ""; }
		size_t size() const { return p ? strlen(p) : 0; }
		size_t Length() const { return size(); }
		size_t length() const { return size(); }
	};

	// A list. Raw is what the decoded struct holds, View what Get() hands out.
	template <typename View, typename Raw>
	struct List {
		const Raw* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const List* operator->() const { return this; }
		uint32_t size() const { return n; }
		View Get(uint32_t i) const { return View{ &p[i] }; }
	};

	// A list of plain numbers.
	template <typename T>
	struct Numbers {
		const T* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const Numbers* operator->() const { return this; }
		uint32_t size() const { return n; }
		T Get(uint32_t i) const { return p[i]; }
		const T* begin() const { return p; }
		const T* end() const { return p + n; }
	};

	// A list of the uint8/uint16 wrapper messages, read as the numbers they hold.
	template <typename Raw>
	struct Wrapped {
		const Raw* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const Wrapped* operator->() const { return this; }
		uint32_t size() const { return n; }
		uint32_t Get(uint32_t i) const { return p[i].value; }
	};

	struct BytesList {
		pb_bytes_array_t* const* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const BytesList* operator->() const { return this; }
		uint32_t size() const { return n; }
		Bytes Get(uint32_t i) const { return Bytes{ p[i] }; }
	};

	struct StringList {
		char* const* p = nullptr;
		uint32_t n = 0;
		explicit operator bool() const { return n != 0; }
		const StringList* operator->() const { return this; }
		uint32_t size() const { return n; }
		String Get(uint32_t i) const { return String{ p[i] }; }
	};

"""

TAIL = """
	// A decoded message and the view of it. The memory decoding allocated goes with it.
	template <typename View, typename Raw>
	struct Message {
		std::shared_ptr<Raw> raw;
		explicit operator bool() const { return raw != nullptr; }
		View operator->() const { return View{ raw.get() }; }
		View get() const { return View{ raw.get() }; }
		operator View() const { return View{ raw.get() }; }
	};

	template <typename View, typename Raw>
	inline Message<View, Raw> Decode(const pb_msgdesc_t* fields, const uint8_t* data, size_t size) {
		Raw* raw = new Raw();
		pb_istream_t stream = pb_istream_from_buffer(data, size);
		if (!pb_decode(&stream, fields, raw)) {
			pb_release(fields, raw);
			delete raw;
			return {};
		}
		return { std::shared_ptr<Raw>(raw, [fields](Raw* r) { pb_release(fields, r); delete r; }) };
	}

	template <typename View, typename Raw, typename Blob>
	inline Message<View, Raw> Decode(const pb_msgdesc_t* fields, const Blob& blob) {
		return Decode<View, Raw>(fields, blob.data(), blob.size());
	}

	// ---- Building a message to send ----
	// The same calls the flatbuffers builder took: CreateX(builder, fields...) in the schema's
	// field order, builder.CreateVector(), builder.CreateString(), XBuilder with add_field().
	// What they return are pointers into memory the builder owns.
	template <typename T> struct Fields;

	template <typename T>
	struct Ref {
		T* p = nullptr;
		Ref() {}
		Ref(int) {}
		Ref(T* ptr) : p(ptr) {}
	};

	struct BytesRef {
		pb_bytes_array_t* p = nullptr;
		BytesRef() {}
		BytesRef(int) {}
		BytesRef(pb_bytes_array_t* ptr) : p(ptr) {}
	};

	struct StrRef {
		char* p = nullptr;
		StrRef() {}
		StrRef(int) {}
		StrRef(char* ptr) : p(ptr) {}
	};

	// A list of T, as the generated structs hold one.
	template <typename T>
	struct Vec {
		T* p = nullptr;
		pb_size_t n = 0;
		Vec() {}
		Vec(int) {}
		Vec(T* ptr, pb_size_t count) : p(ptr), n(count) {}
	};

	class Builder {
	public:
		Builder() {}
		explicit Builder(size_t) {}
		Builder(const Builder&) = delete;
		Builder& operator=(const Builder&) = delete;
		~Builder() {
			for (void* block : blocks_) {
				free(block);
			}
		}

		// Zeroed, and freed with the builder.
		template <typename T>
		T* New(size_t count = 1) {
			void* block = calloc(count ? count : 1, sizeof(T));
			blocks_.push_back(block);
			return static_cast<T*>(block);
		}

		BytesRef CreateVector(const uint8_t* data, size_t len) {
			pb_bytes_array_t* bytes = static_cast<pb_bytes_array_t*>(calloc(1, PB_BYTES_ARRAY_T_ALLOCSIZE(len)));
			blocks_.push_back(bytes);
			bytes->size = static_cast<pb_size_t>(len);
			if (len) {
				memcpy(bytes->bytes, data, len);
			}
			return { bytes };
		}
		Vec<np2_structs_uint16> CreateVector(const uint16_t* values, size_t count) {
			np2_structs_uint16* list = New<np2_structs_uint16>(count);
			for (size_t i = 0; i < count; i++) {
				list[i].value = values[i];
			}
			return { list, static_cast<pb_size_t>(count) };
		}
		Vec<np2_structs_uint16> CreateVector(const std::vector<uint16_t>& values) {
			return CreateVector(values.data(), values.size());
		}
		Vec<uint64_t> CreateVector(const uint64_t* values, size_t count) {
			uint64_t* list = New<uint64_t>(count);
			for (size_t i = 0; i < count; i++) {
				list[i] = values[i];
			}
			return { list, static_cast<pb_size_t>(count) };
		}
		Vec<uint64_t> CreateVector(const std::vector<uint64_t>& values) {
			return CreateVector(values.data(), values.size());
		}
		Vec<uint32_t> CreateVector(const std::vector<uint32_t>& values) {
			uint32_t* list = New<uint32_t>(values.size());
			for (size_t i = 0; i < values.size(); i++) {
				list[i] = values[i];
			}
			return { list, static_cast<pb_size_t>(values.size()) };
		}
		template <typename T>
		Vec<T> CreateVector(const std::vector<Ref<T>>& items) {
			T* list = New<T>(items.size());
			for (size_t i = 0; i < items.size(); i++) {
				list[i] = *items[i].p;
			}
			return { list, static_cast<pb_size_t>(items.size()) };
		}
		Vec<char*> CreateVector(const std::vector<StrRef>& items) {
			char** list = New<char*>(items.size());
			for (size_t i = 0; i < items.size(); i++) {
				list[i] = items[i].p;
			}
			return { list, static_cast<pb_size_t>(items.size()) };
		}
		StrRef CreateString(const char* text) {
			const size_t len = strlen(text);
			char* copy = New<char>(len + 1);
			memcpy(copy, text, len);
			return { copy };
		}

		// The message to send.
		template <typename T>
		void Finish(Ref<T> root) {
			fields_ = Fields<T>::get();
			root_ = root.p;
		}

		// The finished message as it goes on the wire. Empty if nothing was finished or it
		// could not be encoded.
		std::vector<uint8_t> Serialize() const {
			size_t size = 0;
			if (!root_ || !pb_get_encoded_size(&size, fields_, root_)) {
				return {};
			}
			std::vector<uint8_t> out(size);
			pb_ostream_t stream = pb_ostream_from_buffer(out.data(), out.size());
			if (!pb_encode(&stream, fields_, root_)) {
				return {};
			}
			return out;
		}

	private:
		std::vector<void*> blocks_;
		const pb_msgdesc_t* fields_ = nullptr;
		const void* root_ = nullptr;
	};

//@BUILDERS@
}

// np2::Decode for the message named: PB_DECODE(RoomDataInternal, bytes), bytes being a std::vector<u8>.
// ("struct": the view of CreateJoinRoomRequest shares its name with the function that builds a JoinRoomRequest.)
#define PB_DECODE(name, blob) np2::Decode<struct np2::name, np2_structs_##name>(np2_structs_##name##_fields, blob)
"""

out = [HEAD]
for name, _ in messages:
    if name not in WRAPPERS:
        out.append('\tstruct %s;\n' % name)
out.append('\n')
bodies = []
for name, fields in messages:
    if name in WRAPPERS:
        continue
    # A message that was not sent reads as an empty one, as in protobuf proper. Whether it was
    # sent is what the bool conversion says.
    out.append('\tstruct %s {\n\t\tconst np2_structs_%s* m;\n\t\tbool present;\n'
               '\t\t%s(const np2_structs_%s* p = nullptr) : m(p ? p : &Empty()), present(p != nullptr) {}\n'
               '\t\tstatic const np2_structs_%s& Empty() { static const np2_structs_%s empty{}; return empty; }\n'
               '\t\texplicit operator bool() const { return present; }\n\t\tconst %s* operator->() const { return this; }\n' % (name, name, name, name, name, name, name))
    for label, ftype, fname in fields:
        rep = label == 'repeated'
        if ftype in SCALARS:
            if rep:
                out.append('\t\tNumbers<%s> %s() const { return { m->%s, m->%s_count }; }\n' % (SCALARS[ftype], fname, fname, fname))
            else:
                out.append('\t\t%s %s() const { return m->%s; }\n' % (SCALARS[ftype], fname, fname))
        elif ftype in WRAPPERS:
            if rep:
                out.append('\t\tWrapped<np2_structs_%s> %s() const { return { m->%s, m->%s_count }; }\n' % (ftype, fname, fname, fname))
            else:
                out.append('\t\tuint32_t %s() const { return m->has_%s ? m->%s.value : 0; }\n' % (fname, fname, fname))
        elif ftype == 'string':
            if rep:
                out.append('\t\tStringList %s() const { return { m->%s, m->%s_count }; }\n' % (fname, fname, fname))
            else:
                out.append('\t\tString %s() const { return { m->%s }; }\n' % (fname, fname))
        elif ftype == 'bytes':
            if rep:
                out.append('\t\tBytesList %s() const { return { m->%s, m->%s_count }; }\n' % (fname, fname, fname))
            else:
                out.append('\t\tBytes %s() const { return { m->%s }; }\n' % (fname, fname))
        elif rep:
            out.append('\t\tinline List<%s, np2_structs_%s> %s() const;\n' % (ftype, ftype, fname))
            bodies.append('\tinline List<%s, np2_structs_%s> %s::%s() const { return { m->%s, m->%s_count }; }\n' % (ftype, ftype, name, fname, fname, fname))
        else:
            out.append('\t\tinline %s %s() const;\n' % (ftype, fname))
            bodies.append('\tinline %s %s::%s() const { return { m->has_%s ? &m->%s : nullptr }; }\n' % (ftype, name, fname, fname, fname))
    out.append('\t};\n\n')
out.extend(bodies)

# The uint8/uint16 wrappers are always sent: RPCN rejects a message that lacks one.
build = []
for name, fields in messages:
    if name in WRAPPERS:
        continue
    raw = 'np2_structs_%s' % name
    build.append('\ttemplate <> struct Fields<%s> { static const pb_msgdesc_t* get() { return %s_fields; } };\n' % (raw, raw))
    params, sets, adders, init = [], [], [], []
    for label, ftype, fname in fields:
        rep = label == 'repeated'
        if rep:
            if ftype in SCALARS:
                ptype = 'Vec<%s>' % SCALARS[ftype]
            elif ftype in WRAPPERS:
                ptype = 'Vec<np2_structs_%s>' % ftype
            elif ftype == 'string':
                ptype = 'Vec<char*>'
            elif ftype == 'bytes':
                ptype = 'Vec<pb_bytes_array_t*>'
            else:
                ptype = 'Vec<np2_structs_%s>' % ftype
            setter = 'm->%s = %s.p; m->%s_count = %s.n;' % (fname, fname, fname, fname)
        elif ftype in SCALARS:
            ptype = SCALARS[ftype]
            setter = 'm->%s = %s;' % (fname, fname)
        elif ftype in WRAPPERS:
            ptype = 'uint32_t'
            setter = 'm->has_%s = true; m->%s.value = %s;' % (fname, fname, fname)
            init.append('m->has_%s = true;' % fname)
        elif ftype == 'string':
            ptype = 'StrRef'
            setter = 'm->%s = %s.p;' % (fname, fname)
        elif ftype == 'bytes':
            ptype = 'BytesRef'
            setter = 'm->%s = %s.p;' % (fname, fname)
        else:
            ptype = 'Ref<np2_structs_%s>' % ftype
            setter = 'if (%s.p) { m->has_%s = true; m->%s = *%s.p; }' % (fname, fname, fname, fname)
        params.append('%s %s = 0' % (ptype, fname))
        sets.append(setter)
        adders.append('\t\tvoid add_%s(%s %s) { %s }\n' % (fname, ptype, fname, setter))
    build.append('\tinline Ref<%s> Create%s(Builder& b%s) {\n\t\t%s* m = b.New<%s>();\n%s\t\treturn { m };\n\t}\n' % (
        raw, name, ''.join(', ' + x for x in params), raw, raw, ''.join('\t\t%s\n' % x for x in sets)))
    build.append('\tstruct %sBuilder {\n\t\t%s* m;\n\t\texplicit %sBuilder(Builder& b) : m(b.New<%s>()) { %s }\n%s\t\tRef<%s> Finish() { return { m }; }\n\t};\n\n' % (
        name, raw, name, raw, ' '.join(init), ''.join(adders), raw))
out.append(TAIL.replace('//@BUILDERS@\n', ''.join(build)))
with open(VIEW, 'w', encoding='utf-8', newline='\n') as f:
    f.writelines(out)

sys.exit(subprocess.call([sys.executable, os.path.abspath(GENERATOR), '-D', '.', '-f', 'np2_structs.options', 'np2_structs.proto'], cwd=DIR))
