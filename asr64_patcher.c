#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct section {
  uint64_t address;
  size_t offset, length;
};
struct function {
  size_t begin, end;
  int thumb;
};
struct image {
  uint32_t cpu, subtype;
  struct section text, strings;
  uint64_t base;
  size_t functions, functions_length;
  int have_functions;
  struct function *bounds;
  size_t nfunctions;
};
static uint16_t le16(const unsigned char *p) {
  return (uint16_t)p[0] | (uint16_t)p[1] << 8;
}
static uint32_t le32(const unsigned char *p) {
  return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
         (uint32_t)p[3] << 24;
}
static uint64_t le64(const unsigned char *p) {
  return le32(p) | (uint64_t)le32(p + 4) << 32;
}
static void put32(unsigned char *p, uint32_t v) {
  for (unsigned i = 0; i < 4; ++i)
    p[i] = (unsigned char)(v >> (8 * i));
}
static void put16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
}
static int range(size_t off, uint64_t count, size_t length) {
  return off <= length && count <= length - off;
}
static int error(const char *message) {
  fprintf(stderr, "asr64_patcher: %s\n", message);
  return -1;
}

static int parse(const unsigned char *b, size_t n, struct image *im) {
  if (n < 28)
    return error("truncated Mach-O header");
  int wide = le32(b) == 0xfeedfacf;
  if (!wide && le32(b) != 0xfeedface)
    return error("expected a thin little-endian Mach-O");
  size_t head = wide ? 32 : 28;
  if (n < head || le32(b + 12) != 2)
    return error("expected a Mach-O executable");
  im->cpu = le32(b + 4);
  im->subtype = le32(b + 8);
  if ((wide && (im->cpu != 0x100000c || (im->subtype & 0xffffff) > 2)) ||
      (!wide && (im->cpu != 12 ||
                 (im->subtype != 6 && im->subtype != 9 &&
                  im->subtype != 11 && im->subtype != 12))))
    return error(
        "unsupported architecture, expected ARMv6, ARMv7, ARMv7s, ARMv7k or ARM64");
  uint32_t commands = le32(b + 16), bytes = le32(b + 20);
  if (!range(head, bytes, n) || commands > bytes / 8)
    return error("invalid load-command bounds");
  size_t end = head + bytes, p = head;
  unsigned texts = 0, strings = 0;
  for (uint32_t i = 0; i < commands; ++i) {
    if (!range(p, 8, end))
      return error("truncated load command");
    uint32_t cmd = le32(b + p), size = le32(b + p + 4);
    if (size < 8 || size % 4 || !range(p, size, end))
      return error("invalid load command size");
    if (cmd == 0x26) {
      if (size != 16 || im->have_functions ||
          !range(le32(b + p + 8), le32(b + p + 12), n))
        return error("invalid function starts");
      im->have_functions = 1;
      im->functions = le32(b + p + 8);
      im->functions_length = le32(b + p + 12);
    }
    if (cmd == (wide ? 0x19u : 1u)) {
      size_t fixed = wide ? 72 : 56, step = wide ? 80 : 68;
      if (size < fixed)
        return error("truncated segment");
      uint64_t vm = wide ? le64(b + p + 24) : le32(b + p + 24),
               vs = wide ? le64(b + p + 32) : le32(b + p + 28);
      uint64_t fo = wide ? le64(b + p + 40) : le32(b + p + 32),
               fs = wide ? le64(b + p + 48) : le32(b + p + 36);
      if (!memcmp(b + p + 8, "__TEXT\0", 7))
        im->base = vm;
      uint32_t count = le32(b + p + (wide ? 64 : 48));
      if (fo > n || fs > n - fo || vs < fs || vm > UINT64_MAX - vs ||
          count > (size - fixed) / step)
        return error("invalid segment bounds");
      for (uint32_t j = 0; j < count; ++j) {
        size_t s = p + fixed + j * step;
        uint64_t a = wide ? le64(b + s + 32) : le32(b + s + 32),
                 len = wide ? le64(b + s + 40) : le32(b + s + 36);
        size_t off = le32(b + s + (wide ? 48 : 40));
        uint32_t flags = le32(b + s + (wide ? 64 : 56));
        if (a < vm || a - vm > vs || len > vs - (a - vm))
          return error("invalid section address");
        unsigned type = flags & 255;
        if (type != 1 && type != 12 && type != 18 &&
            (!range(off, len, n) || off < fo || off - fo > fs ||
             len > fs - (off - fo)))
          return error("invalid section file bounds");
        struct section section = {a, off, (size_t)len};
        if (!memcmp(b + s, "__text\0", 7) &&
            !memcmp(b + s + 16, "__TEXT\0", 7)) {
          if (type != 0 || !(flags & 0x80000000u) ||
              !(le32(b + p + (wide ? 60 : 44)) & 4))
            return error("text section is not executable");
          im->text = section;
          ++texts;
        }
        if (!memcmp(b + s, "__cstring\0", 10) &&
            !memcmp(b + s + 16, "__TEXT\0", 7)) {
          if (type != 2)
            return error("invalid string section type");
          im->strings = section;
          ++strings;
        }
      }
    }
    p += size;
  }
  if (p != end || texts != 1 || strings != 1 || !im->text.length ||
      !im->strings.length)
    return error("missing or ambiguous text/string sections");
  if (wide &&
      (im->text.address % 4 || im->text.offset % 4 || im->text.length % 4))
    return error("unaligned ARM64 text");
  return 0;
}
/* Old ARMv7 binaries lack LC_FUNCTION_STARTS. */
static int thumb_prologue(const unsigned char *code, size_t p, size_t end) {
  if (end - p < 4)
    return 0;
  unsigned push = le16(code + p), registers = push & 255, count = 0;
  if ((push & 0xff80) != 0xb580)
    return 0;
  for (; registers; registers >>= 1)
    count += registers & 1;
  return le16(code + p + 2) == (0xaf00 | (count - 1));
}
static int legacy_function_starts(const unsigned char *b, struct image *im) {
  if (im->cpu != 12 || im->subtype != 9 || im->text.address % 2 ||
      im->text.offset % 2 || im->text.length % 2)
    return error("missing function starts");
  const unsigned char *code = b + im->text.offset;
  size_t count = 0;
  for (size_t p = 0; p < im->text.length; p += 2)
    count += thumb_prologue(code, p, im->text.length);
  if (!count || count > SIZE_MAX / sizeof(*im->bounds))
    return error("missing Thumb function prologues");
  im->bounds = calloc(count, sizeof(*im->bounds));
  if (!im->bounds)
    return error("out of memory");
  for (size_t p = 0; p < im->text.length; p += 2) {
    if (!thumb_prologue(code, p, im->text.length))
      continue;
    if (im->nfunctions)
      im->bounds[im->nfunctions - 1].end = p;
    im->bounds[im->nfunctions++] = (struct function){p, im->text.length, 1};
  }
  return 0;
}
static int function_starts(const unsigned char *b, struct image *im) {
  if (!im->have_functions)
    return legacy_function_starts(b, im);
  if (!im->functions_length)
    return error("missing function starts");
  uint64_t address = im->base, delta = 0;
  size_t capacity = 0;
  unsigned shift = 0;
  int terminated = 0;
  for (size_t i = 0; i < im->functions_length; ++i) {
    unsigned byte = b[im->functions + i];
    if (terminated) {
      if (byte)
        return error("nonzero function-start padding");
      continue;
    }
    if (shift >= 63 || (uint64_t)(byte & 127) > (UINT64_MAX >> shift))
      return error("invalid function-start delta");
    delta |= (uint64_t)(byte & 127) << shift;
    if (byte & 128) {
      shift += 7;
      continue;
    }
    if (!delta) {
      terminated = 1;
      continue;
    }
    if (address > UINT64_MAX - delta)
      return error("function-start overflow");
    address += delta;
    uint64_t pc = im->cpu == 12 ? address & ~UINT64_C(1) : address;
    if (pc < im->text.address || pc - im->text.address >= im->text.length ||
        pc % (im->cpu == 12 ? 2 : 4))
      return error("invalid function boundary");
    size_t begin = (size_t)(pc - im->text.address);
    if (im->nfunctions) {
      struct function *previous = &im->bounds[im->nfunctions - 1];
      if (begin <= previous->begin)
        return error("unordered function starts");
      previous->end = begin;
    }
    if (im->nfunctions == capacity) {
      size_t next = capacity ? capacity * 2 : 64;
      if (next > im->functions_length)
        next = im->functions_length;
      if (next > SIZE_MAX / sizeof(*im->bounds))
        return error("too many function starts");
      struct function *bounds = realloc(im->bounds, next * sizeof(*bounds));
      if (!bounds)
        return error("out of memory");
      im->bounds = bounds;
      capacity = next;
    }
    im->bounds[im->nfunctions++] =
        (struct function){begin, im->text.length, (address & 1) != 0};
    shift = 0;
    delta = 0;
  }
  if (!terminated || !im->nfunctions)
    return error("missing or unterminated function starts");
  return 0;
}
static const struct function *function_at(const struct image *im, size_t site) {
  size_t lo = 0, hi = im->nfunctions;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    const struct function *f = &im->bounds[mid];
    if (site < f->begin)
      hi = mid;
    else if (site >= f->end)
      lo = mid + 1;
    else
      return f;
  }
  return NULL;
}
static int64_t sx(uint64_t x, unsigned bits) {
  return (int64_t)(x ^ (UINT64_C(1) << (bits - 1))) -
         (int64_t)(UINT64_C(1) << (bits - 1));
}
static int literal(const unsigned char *b, const struct section *s,
                   const char *str, uint64_t *address) {
  size_t len = strlen(str) + 1, found = 0;
  if (len > s->length)
    return error("missing signature diagnostic");
  for (size_t i = 0; i <= s->length - len; ++i)
    if ((i == 0 || b[s->offset + i - 1] == 0) &&
        !memcmp(b + s->offset + i, str, len - 1) &&
        (b[s->offset + i + len - 1] == 0 ||
         (i + len < s->length && b[s->offset + i + len - 1] == '.' &&
          b[s->offset + i + len] == 0))) {
      *address = s->address + i;
      ++found;
    }
  return found == 1 ? 0 : error("missing or ambiguous signature diagnostic");
}
/* The 1.0 and 1.1.4 ARMv6 ASR binaries share this entire check. Pwnage 1.1.4
 * replaces only the middle 12 bytes with zeroes; require both sides of that
 * exact check to avoid changing unrelated ARMv6 code. */
static int armv6_later(unsigned char *b, const struct image *im,
                       uint64_t failed, uint64_t passed);
static int thumb_pass_jump(unsigned char *b, const struct image *im,
                           uint64_t failed, uint64_t passed, const char *arch);
static int thumb_call(const unsigned char *code, size_t p, size_t end);
static int armv6(unsigned char *b, const struct image *im) {
  static const unsigned char before[] = {0x00, 0x2b, 0x09, 0xd0, 0x05, 0xe0};
  static const unsigned char original[] = {0x23, 0x48, 0x09, 0xf0, 0x4c, 0xed,
                                           0x01, 0x25, 0x50, 0x24, 0x09, 0xe0};
  static const unsigned char after[] = {0x21, 0x48, 0x09, 0xf0, 0x46, 0xed};
  static const unsigned char zeros[sizeof(original)] = {0};
  uint64_t failed, passed;
  if (literal(b, &im->strings, "Image failed signature verification", &failed) ||
      literal(b, &im->strings, "Image passed signature verification", &passed))
    return -1;
  (void)failed;
  (void)passed;
  if (im->text.offset % 2 || im->text.length % 2)
    return error("unaligned ARMv6 text");
  const size_t context = sizeof(before) + sizeof(original) + sizeof(after);
  size_t found = 0, site = 0;
  int already = 0;
  for (size_t i = 0; i + context <= im->text.length; i += 2) {
    size_t p = im->text.offset + i;
    if (memcmp(b + p, before, sizeof(before)) ||
        memcmp(b + p + sizeof(before) + sizeof(original), after,
               sizeof(after)))
      continue;
    const unsigned char *middle = b + p + sizeof(before);
    if (!memcmp(middle, original, sizeof(original)))
      already = 0;
    else if (!memcmp(middle, zeros, sizeof(zeros)))
      already = 1;
    else
      continue;
    site = p + sizeof(before);
    ++found;
  }
  if (found == 0)
    return armv6_later(b, im, failed, passed);
  if (found != 1)
    return error("ambiguous ARMv6 signature check");
  if (!already)
    memset(b + site, 0, sizeof(original));
  printf("ARMv6 ASR signature check at file offset 0x%zx%s\n", site,
         already ? " (already patched)" : "");
  return 0;
}
static int64_t thumb_b(const unsigned char *code, size_t p, size_t length) {
  unsigned op = le16(code + p);
  if ((op & 0xf800) != 0xe000)
    return -1;
  int64_t target = (int64_t)p + 4 + ((int16_t)(op << 5) >> 4);
  return target >= 0 && (uint64_t)target < length ? target : -1;
}
/* Unique Thumb "ldr r0, =string" load, absolute or PIC (ldr r0, =off; add r0, pc). */
static int thumb_string_load(const unsigned char *code, const struct image *im,
                             uint64_t string, size_t *at) {
  size_t references = 0;
  for (size_t p = 0; p + 2 <= im->text.length; p += 2) {
    unsigned op = le16(code + p);
    if ((op & 0xff00) != 0x4800)
      continue;
    uint64_t pool = ((im->text.address + p + 4) & ~UINT64_C(3)) +
                    (op & 255) * 4;
    if (pool < im->text.address || pool - im->text.address > im->text.length - 4)
      continue;
    uint32_t value = le32(code + (size_t)(pool - im->text.address));
    int hit = value == string;
    for (size_t k = p + 2; !hit && k < p + 8 && k + 2 <= im->text.length; k += 2)
      if (le16(code + k) == 0x4478)
        hit = (uint32_t)(value + im->text.address + k + 4) == (uint32_t)string;
    if (!hit)
      continue;
    *at = p;
    ++references;
  }
  return (int)references;
}
/* 3.0 ARMv7 and 4.x ARMv6: the "passed" block ends in "b exit" right before
 * the failed block, which logs and stores EAUTH (0x50). Jump to that exit
 * before the failed block logs. Returns 1 when this layout does not match. */
static int thumb_pass_jump(unsigned char *b, const struct image *im,
                           uint64_t failed, uint64_t passed, const char *arch) {
  const unsigned char *code = b + im->text.offset;
  size_t fail = 0, pass_load = 0;
  if (thumb_string_load(code, im, failed, &fail) != 1 ||
      thumb_string_load(code, im, passed, &pass_load) != 1 ||
      fail + 14 > im->text.length)
    return 1;
  int pic = le16(code + fail + 4) == 0x4478 && thumb_call(code, fail + 6, im->text.length);
  /* The passed block must be exactly load, [add pc], call, b exit. */
  if (pic ? !(pass_load + 10 == fail && le16(code + pass_load + 2) == 0x4478 &&
              thumb_call(code, pass_load + 4, im->text.length))
          : !(pass_load + 8 == fail && thumb_call(code, pass_load + 2, im->text.length) &&
              (le16(code + fail + 4) & 0xc000) == 0xc000))
    return 1;
  int64_t pass = thumb_b(code, fail - 2, im->text.length);
  int64_t delta = pass - (int64_t)fail - 2 - 4;
  uint16_t jump = 0xe000u | ((uint16_t)(delta / 2) & 0x7ff);
  unsigned first = le16(code + fail + 2);
  unsigned status = le16(code + (pic ? fail + 2 : fail + 6));
  if (pass < 0 || pass <= (int64_t)fail || delta > 2046 ||
      !(pic ? (status & 0xf8ff) == 0x2050 || first == jump
            : (status & 0xf8ff) == 0x2050 && ((first & 0xf800) == 0xf000 || first == jump)))
    return 1;
  printf("%s ASR signature branch at file offset 0x%zx%s\n", arch,
         im->text.offset + fail + 2, first == jump ? " (already patched)" : "");
  put16(b + im->text.offset + fail + 2, jump);
  return 0;
}
static int armv6_later(unsigned char *b, const struct image *im,
                       uint64_t failed, uint64_t passed) {
  const unsigned char *code = b + im->text.offset;
  size_t fail = 0;
  int references = thumb_string_load(code, im, failed, &fail);
  int quiet = le16(code + fail + 2) == 0x46c0 && le16(code + fail + 4) == 0x46c0;
  if (references != 1 || fail < 0x102 || fail + 24 > im->text.length ||
      !(quiet || ((le16(code + fail + 2) & 0xf800) == 0xf000 &&
                  (le16(code + fail + 4) & 0xc000) == 0xc000)))
    return thumb_pass_jump(b, im, failed, passed, "ARMv6")
               ? error("unrecognized ARMv6 signature diagnostic") : 0;

  /* Every layout reaches the diagnostic both from a missing signature and from
   * an exhausted certificate search, so the patch makes the diagnostic block
   * leave exactly the state of the adjacent "passed" block. */
  size_t site = fail + 6;
  uint16_t replacement, original = le16(code + site);
  int64_t pass = thumb_b(code, fail - 2, im->text.length);
  if (le16(code + fail + 6) == 0x2501 &&
      (le16(code + fail + 8) == 0x2450 || le16(code + fail + 8) == 0x2400) &&
      le16(code + fail + 10) == 0xe009 &&
      le16(code + fail + 18) == 0x2501 &&
      le16(code + fail + 20) == 0x2400) {
    /* Early 2.0: r5=1, r4=0 is the passed state. */
    site = fail + 8;
    original = le16(code + site);
    replacement = 0x2400;
  } else if ((original == 0x2650 || original == 0x2600) &&
             le16(code + fail - 4) == 0x2600 && pass >= 0 &&
             thumb_b(code, fail + 8, im->text.length) == pass) {
    /* 2.0/2.2.1: both blocks join with only r6 differing. */
    replacement = 0x2600;
  } else if (le16(code + fail + 8) == 0x469b &&
             le16(code + fail + 12) == 0x980f && pass >= 0) {
    /* 3.x: the failed path stores EAUTH in fp; jump to the passed exit. */
    int64_t delta = pass - (int64_t)site - 4;
    if (delta < -2048 || delta > 2046)
      return error("ARMv6 signature branch is out of range");
    replacement = 0xe000u | ((uint16_t)(delta / 2) & 0x7ff);
    if (original != 0x2350 && original != replacement)
      return error("unrecognized ARMv6 signature status");
  } else {
    return thumb_pass_jump(b, im, failed, passed, "ARMv6")
               ? error("unrecognized ARMv6 signature failure layout") : 0;
  }
  /* The diagnostic's ldr stays so a patched binary is still recognized. */
  printf("ARMv6 ASR signature branch at file offset 0x%zx%s\n",
         im->text.offset + fail + 2,
         quiet && original == replacement ? " (already patched)" : "");
  put16(b + im->text.offset + fail + 2, 0x46c0);
  put16(b + im->text.offset + fail + 4, 0x46c0);
  put16(b + im->text.offset + site, replacement);
  return 0;
}
static size_t thumb_size(const unsigned char *code, size_t p) {
  return (le16(code + p) >> 11) >= 29 ? 4 : 2;
}
static unsigned thumb_imm16(const unsigned char *code) {
  unsigned a = le16(code), b = le16(code + 2);
  return ((a & 15) << 12) | (((a >> 10) & 1) << 11) | (((b >> 12) & 7) << 8) |
         (b & 255);
}
static int thumb_call(const unsigned char *code, size_t p, size_t end) {
  return end - p >= 4 && (le16(code + p) & 0xf800) == 0xf000 &&
         (le16(code + p + 2) & 0xc000) == 0xc000;
}
static int thumb_branch(const unsigned char *code, size_t p, size_t end,
                        int64_t *target, int *condition) {
  unsigned a = le16(code + p), b = end - p >= 4 ? le16(code + p + 2) : 0;
  int64_t delta;
  *condition = -1;
  if ((a & 0xf800) == 0xe000) {
    delta = sx((a & 0x7ff) << 1, 12);
  } else if ((a & 0xf000) == 0xd000 && ((a >> 8) & 15) < 14) {
    *condition = (a >> 8) & 15;
    delta = sx((a & 255) << 1, 9);
  } else if ((a & 0xf500) == 0xb100) {
    *condition = 16 + ((a >> 11) & 1);
    delta = (((a >> 9) & 1) << 6) | (((a >> 3) & 31) << 1);
  } else if ((a & 0xf800) == 0xf000 && (b & 0xd000) == 0x8000 &&
             ((a >> 6) & 15) < 14) {
    *condition = (a >> 6) & 15;
    delta =
        sx((((a >> 10) & 1) << 20) | (((b >> 11) & 1) << 19) |
               (((b >> 13) & 1) << 18) | ((a & 63) << 12) | ((b & 0x7ff) << 1),
           21);
  } else if ((a & 0xf800) == 0xf000 && (b & 0xd000) == 0x9000) {
    unsigned s = (a >> 10) & 1;
    delta = sx((s << 24) | ((1 ^ ((b >> 13) & 1) ^ s) << 23) |
                   ((1 ^ ((b >> 11) & 1) ^ s) << 22) | ((a & 0x3ff) << 12) |
                   ((b & 0x7ff) << 1),
               25);
  } else {
    return 0;
  }
  *target = (int64_t)p + 4 + delta;
  return 1;
}
static int thumb_string(const unsigned char *code, size_t p, size_t end,
                        uint64_t vm, uint64_t string) {
  if (end - p >= 4 && (le16(code + p) & 0xff00) == 0x4800 &&
      le16(code + p + 2) == 0x4478) {
    uint64_t pool = ((vm + p + 4) & ~UINT64_C(3)) + (le16(code + p) & 255) * 4;
    if (pool >= vm && pool - vm <= end && end - (size_t)(pool - vm) >= 4)
      return (uint32_t)(vm + p + 6 + le32(code + (size_t)(pool - vm))) ==
             string;
  }
  if (end - p < 10)
    return 0;
  if ((le16(code + p) & 0xfbf0) != 0xf240 || (le16(code + p + 2) & 0x8f00) ||
      (le16(code + p + 4) & 0xfbf0) != 0xf2c0 ||
      (le16(code + p + 6) & 0x8f00) || le16(code + p + 8) != 0x4478)
    return 0;
  uint32_t value = thumb_imm16(code + p) | (thumb_imm16(code + p + 4) << 16);
  return (uint32_t)(vm + p + 12 + value) == string;
}
static int thumb_reaches(const unsigned char *code, size_t begin, size_t end,
                         unsigned char *boundary, size_t start, size_t goal) {
  size_t pending[128], head = 0, tail = 0;
  for (size_t i = 0; i < end - begin; ++i)
    boundary[i] &= (unsigned char)~2u;
  pending[tail++] = start;
  while (head < tail) {
    size_t p = pending[head++];
    if (p < begin || p >= end || !(boundary[p - begin] & 1) ||
        (boundary[p - begin] & 4))
      return 0;
    if (boundary[p - begin] & 2)
      continue;
    boundary[p - begin] |= 2;
    if (p == goal)
      return 1;
    unsigned op = le16(code + p);
    if (thumb_call(code, p, end) || (op & 0xff00) == 0x4700 ||
        (op & 0xff00) == 0xbd00)
      continue;
    int condition;
    int64_t target;
    size_t next = p + thumb_size(code, p);
    if (tail + 2 > sizeof(pending) / sizeof(pending[0]))
      return 0;
    if (thumb_branch(code, p, end, &target, &condition)) {
      if (target < (int64_t)begin || target >= (int64_t)end)
        return 0;
      pending[tail++] = (size_t)target;
      if (condition == -1)
        continue;
    }
    if (next < end)
      pending[tail++] = next;
  }
  return 0;
}
struct thumb_patch {
  size_t site;
  uint32_t replacement;
  int patched;
};
static int thumb_jump(size_t site, size_t target, uint32_t *replacement) {
  int64_t delta = (int64_t)target - (int64_t)site - 4;
  if (delta % 2 || delta < -(INT64_C(1) << 24) || delta >= (INT64_C(1) << 24))
    return 0;
  uint32_t d = (uint32_t)delta, s = (d >> 24) & 1;
  *replacement = 0xf000u | (s << 10) | ((d >> 12) & 0x3ff) |
                 ((0x9000u | ((1 ^ ((d >> 23) & 1) ^ s) << 13) |
                   ((1 ^ ((d >> 22) & 1) ^ s) << 11) | ((d >> 1) & 0x7ff))
                  << 16);
  return 1;
}
static int watch_candidate(const unsigned char *code, size_t begin, size_t end,
                           unsigned char *boundary, size_t p, size_t fail,
                           size_t pass, struct thumb_patch *patch) {
  if (p - begin < 10 || end - p < 24 || (boundary[p - begin] & 4) ||
      (le16(code + p) & 0xfbf0) != 0xf200 ||
      (le16(code + p + 2) & 0x8f00) != 0x0100)
    return 0;
  unsigned base = le16(code + p) & 15;
  unsigned field = (((le16(code + p) >> 10) & 1) << 11) |
                   (((le16(code + p + 2) >> 12) & 7) << 8) |
                   (le16(code + p + 2) & 255);
  size_t q = p + 4;
  if (base >= 13 || (le16(code + q) & 0xff00) != 0xa800)
    return 0;
  q += 2;
  int legacy = (le16(code + q) & 0xff00) == 0x2200;
  if (legacy) {
    if (!(le16(code + q) & 255))
      return 0;
    q += 2;
  }
  if (!thumb_call(code, q, end))
    return 0;
  q += 4;
  unsigned reload = 0;
  if ((le16(code + q) & 0xf800) == 0x9800 && (le16(code + q) & 0x0700)) {
    reload = le16(code + q);
    q += 2;
  }
  if (le16(code + q) != 0x2800)
    return 0;
  q += 2;
  int condition;
  int64_t target;
  if (!thumb_branch(code, q, end, &target, &condition) || condition != 1 ||
      !thumb_reaches(code, begin, end, boundary, (size_t)target, fail))
    return 0;
  q += thumb_size(code, q);
  size_t success = q;
  if (thumb_branch(code, q, end, &target, &condition) && condition == -1) {
    if (target < (int64_t)begin || target >= (int64_t)end)
      return 0;
    success = (size_t)target;
  }
  if (!thumb_reaches(code, begin, end, boundary, success, pass) ||
      field < (legacy ? 1u : 4u))
    return 0;
  uint32_t original =
      (legacy ? 0xf890u : 0xf8d0u) | base |
      ((uint32_t)((legacy ? 0 : 0x2000) | (field - (legacy ? 1 : 4))) << 16);
  for (size_t gap = 6; gap <= 10; gap += 2) {
    size_t site = p - gap, guard = site + 4;
    unsigned reg = legacy ? 0 : 2, op = le16(code + guard);
    if (!(boundary[site - begin] & 1) || (boundary[site - begin] & 4) ||
        !(boundary[guard - begin] & 1))
      continue;
    int finalized = 0;
    for (size_t back = 6; back <= 8 && site - begin >= back; back += 2) {
      size_t line = site - back;
      unsigned extra = le16(code + site - 2);
      if ((boundary[line - begin] & 1) && le16(code + line) == 0x200a &&
          thumb_call(code, line + 2, end) &&
          (back == 6 || (extra & 0xf800) == 0x9800 ||
           (extra & 0xff00) == 0x4600))
        finalized = 1;
    }
    if (!finalized)
      continue;
    if ((op & 0xf500) == 0xb100 && !(op & 0x0800) && (op & 7) == reg) {
      if (guard + 2 != p)
        continue;
    } else {
      if (op != (0x2800 | (reg << 8)))
        continue;
      guard += 2;
      if (!thumb_branch(code, guard, end, &target, &condition) ||
          condition != 0 || guard + thumb_size(code, guard) != p)
        continue;
    }
    if (!thumb_branch(code, guard, end, &target, &condition) ||
        target < (int64_t)q || target == (int64_t)success ||
        target >= (int64_t)end || !(boundary[(size_t)target - begin] & 1))
      continue;
    uint32_t replacement;
    if (reload) {
      int64_t delta = (int64_t)success - (int64_t)site - 6;
      if (delta % 2 || delta < -2048 || delta > 2046)
        continue;
      replacement =
          reload | ((0xe000u | ((uint32_t)(delta / 2) & 0x7ff)) << 16);
    } else {
      if (!thumb_jump(site, success, &replacement))
        continue;
    }
    uint32_t current = le32(code + site);
    if (current != original && current != replacement)
      continue;
    patch->site = site;
    patch->replacement = replacement;
    patch->patched = current == replacement;
    return 1;
  }
  return 0;
}
static int thumb_boundaries(const unsigned char *code, size_t begin, size_t end,
                            unsigned char *boundary) {
  unsigned it = 0;
  for (size_t p = begin; p < end;) {
    if (end - p < 2)
      return 0;
    size_t length = thumb_size(code, p);
    if (end - p < length)
      return 0;
    boundary[p - begin] = 1 | (it ? 4 : 0);
    if (it)
      --it;
    unsigned op = le16(code + p), mask = op & 15;
    if ((op & 0xff00) == 0xbf00 && mask) {
      it = 4;
      while (!(mask & 1)) {
        --it;
        mask >>= 1;
      }
    }
    p += length;
  }
  return 1;
}
static int watch_function(const unsigned char *code, const struct section *text,
                          size_t begin, size_t end, uint64_t failed,
                          uint64_t passed, size_t *failure_function,
                          struct thumb_patch *patch) {
  unsigned char *boundary = calloc(end - begin, 1);
  if (!boundary)
    return error("out of memory");
  size_t fail = 0, pass = 0, nf = 0, np = 0;
  if (!thumb_boundaries(code, begin, end, boundary)) {
    free(boundary);
    return 0;
  }
  for (size_t p = begin; p < end; p += thumb_size(code, p)) {
    if (thumb_string(code, p, end, text->address, failed)) {
      fail = p;
      ++nf;
    }
    if (passed && thumb_string(code, p, end, text->address, passed)) {
      pass = p;
      ++np;
    }
  }
  if (!passed) {
    if (nf)
      *failure_function = begin;
    free(boundary);
    return (int)nf;
  }
  if (!nf && np == 1) {
    for (size_t p = begin; p < end; p += thumb_size(code, p)) {
      if (!thumb_call(code, p, end) || (le16(code + p + 2) & 0xd000) != 0xd000)
        continue;
      unsigned a = le16(code + p), b = le16(code + p + 2), sign = (a >> 10) & 1;
      int64_t target = (int64_t)p + 4 +
                       sx((sign << 24) | ((1 ^ ((b >> 13) & 1) ^ sign) << 23) |
                              ((1 ^ ((b >> 11) & 1) ^ sign) << 22) |
                              ((a & 0x3ff) << 12) | ((b & 0x7ff) << 1),
                          25);
      if (target == (int64_t)*failure_function) {
        fail = p;
        ++nf;
      }
    }
  }
  int count = 0;
  if (nf == 1 && np == 1) {
    for (size_t p = begin; p < end; p += thumb_size(code, p))
      count +=
          watch_candidate(code, begin, end, boundary, p, fail, pass, patch);
  }
  free(boundary);
  return count;
}
static int watch(unsigned char *b, const struct image *im) {
  uint64_t failed = 0, passed = 0;
  if (literal(b, &im->strings, "Image failed signature verification",
              &failed) ||
      literal(b, &im->strings, "Image passed signature verification", &passed))
    return -1;
  if (!im->functions_length || im->text.address % 2 || im->text.length % 2)
    return error("missing function starts or unaligned ARMv7k text");
  const unsigned char *code = b + im->text.offset;
  size_t failure_function = 0;
  int count = 0;
  struct thumb_patch patch = {0};
  for (int round = 0; round < 2; ++round) {
    count = 0;
    for (size_t i = 0; i < im->nfunctions; ++i) {
      const struct function *f = &im->bounds[i];
      if (!f->thumb)
        continue;
      int found = watch_function(code, &im->text, f->begin, f->end, failed,
                                 round ? passed : 0, &failure_function, &patch);
      if (found < 0)
        return -1;
      count += found;
    }
    if (count != 1)
      return error("unrecognized or ambiguous ARMv7k signature verification");
  }
  size_t site = im->text.offset + patch.site;
  printf("ARMv7k%s\n  file 0x%zx: %08" PRIx32 " -> %08" PRIx32 "\n",
         patch.patched ? " (already patched)" : "", site, le32(b + site),
         patch.replacement);
  put32(b + site, patch.replacement);
  return 0;
}

struct thumb_diagnostic {
  size_t site, call, width;
  uint32_t original;
  int64_t logger;
};
static int thumb_boundary(const unsigned char *boundary,
                          const struct function *f, size_t p) {
  return p >= f->begin && p < f->end && boundary[p - f->begin] == 1;
}
static int thumb_previous(const unsigned char *code,
                          const unsigned char *boundary,
                          const struct function *f, size_t p,
                          size_t *previous) {
  for (size_t length = 2; length <= 4; length += 2) {
    if (p - f->begin >= length && (boundary[p - length - f->begin] & 1) &&
        thumb_size(code, p - length) == length) {
      *previous = p - length;
      return 1;
    }
  }
  return 0;
}
static int64_t thumb_call_target(const unsigned char *code, uint64_t vm,
                                 size_t call) {
  unsigned first = le16(code + call), second = le16(code + call + 2),
           sign = (first >> 10) & 1;
  uint64_t pc = vm + call + 4;
  if (!(second & 0x1000))
    pc &= ~UINT64_C(3); /* BLX uses a word-aligned PC. */
  int64_t delta = sx((sign << 24) | ((1 ^ ((second >> 13) & 1) ^ sign) << 23) |
                         ((1 ^ ((second >> 11) & 1) ^ sign) << 22) |
                         ((first & 0x3ff) << 12) | ((second & 0x7ff) << 1),
                     25);
  return (int64_t)(pc - vm) + delta;
}
/* Unique PIC r0 string address: "ldr r0, =off; ... add r0, pc" or
 * "movw r0; movt r0; add r0, pc". Reports the first instruction and the add. */
static int thumb_string_add(const unsigned char *code, const struct image *im,
                            uint64_t string, size_t *start, size_t *add) {
  int found = 0;
  for (size_t p = 0; p + 10 <= im->text.length; p += 2) {
    unsigned op = le16(code + p);
    uint32_t value;
    size_t k;
    if ((op & 0xff00) == 0x4800) {
      uint64_t pool = ((im->text.address + p + 4) & ~UINT64_C(3)) + (op & 255) * 4;
      if (pool < im->text.address || pool - im->text.address > im->text.length - 4)
        continue;
      value = le32(code + (size_t)(pool - im->text.address));
      for (k = p + 2; k < p + 8 && le16(code + k) != 0x4478; k += 2)
        ;
      if (k == p + 8)
        continue;
    } else if ((op & 0xfbf0) == 0xf240 && (le16(code + p + 2) & 0x8f00) == 0 &&
               (le16(code + p + 4) & 0xfbf0) == 0xf2c0 &&
               (le16(code + p + 6) & 0x8f00) == 0 && le16(code + p + 8) == 0x4478) {
      value = thumb_imm16(code + p) | thumb_imm16(code + p + 4) << 16;
      k = p + 8;
    } else {
      continue;
    }
    if ((uint32_t)(value + im->text.address + k + 4) != (uint32_t)string)
      continue;
    *start = p;
    *add = k;
    ++found;
  }
  return found;
}
/* Bytes of identical code ending at a and b; calls match by target. */
static size_t thumb_common_prefix(const unsigned char *code, uint64_t vm,
                                  size_t length, size_t a, size_t b,
                                  int *calls) {
  size_t n = 0;
  *calls = 0;
  while (n < 32 && a >= n + 4 && b >= n + 4) {
    size_t x = a - n, y = b - n;
    if (thumb_call(code, x - 4, length) && thumb_call(code, y - 4, length)) {
      if (thumb_call_target(code, vm, x - 4) != thumb_call_target(code, vm, y - 4))
        break;
      n += 4;
      ++*calls;
    } else if (le16(code + x - 2) == le16(code + y - 2)) {
      n += 2;
    } else {
      break;
    }
  }
  return n;
}
/* 5.0 and 7.0 betas: the failed and passed blocks begin after the same
 * cleanup; send the failed log call to the passed block's matching point. */
static int thumb_shared_exit(unsigned char *b, const struct image *im,
                             uint64_t failed, uint64_t passed) {
  const unsigned char *code = b + im->text.offset;
  size_t fstart, fadd, pstart, padd, best = 0, target = 0, ties = 0;
  if (thumb_string_add(code, im, failed, &fstart, &fadd) != 1 ||
      thumb_string_add(code, im, passed, &pstart, &padd) != 1 ||
      fadd + 6 > im->text.length)
    return 1;
  for (size_t t = pstart > 0x30 ? pstart - 0x30 : 2; t <= pstart; t += 2) {
    int calls;
    size_t n = thumb_common_prefix(code, im->text.address, im->text.length,
                                   fstart, t, &calls);
    if (t == fstart || !calls || n < 6)
      continue;
    if (n > best) {
      best = n;
      target = t;
      ties = 1;
    } else if (n == best) {
      ++ties;
    }
  }
  size_t site = fadd + 2;
  uint32_t jump, original = le32(code + site);
  if (!best || ties != 1 || !thumb_jump(site, target, &jump) ||
      (original != jump && !thumb_call(code, site, im->text.length)))
    return 1;
  printf("ARMv7 ASR signature branch at file offset 0x%zx%s\n  -> VM 0x%" PRIx64 "\n",
         im->text.offset + site, original == jump ? " (already patched)" : "",
         im->text.address + target);
  put32(b + im->text.offset + site, jump);
  return 0;
}
static int thumb_fallback(unsigned char *b, const struct image *im,
                          uint64_t failed, uint64_t passed) {
  return thumb_pass_jump(b, im, failed, passed, "ARMv7") &&
         thumb_shared_exit(b, im, failed, passed);
}
static int thumb_diagnostic(const unsigned char *code, uint64_t vm,
                            const struct function *f,
                            const unsigned char *boundary, size_t p,
                            uint64_t string, int failure,
                            struct thumb_diagnostic *diagnostic) {
  if (f->end - p < 14 || !thumb_boundary(boundary, f, p))
    return 0;
  size_t q = p + 4;
  unsigned op = le16(code + q);
  int unrelated = ((op >> 8) & 7) != 0;
  int status = failure && unrelated && (op & 0xf8ff) == 0x2050;
  if (status || (!failure && unrelated && (op & 0xf8ff) == 0x2001))
    q += 2;
  if (f->end - q < 10 || !thumb_boundary(boundary, f, q) ||
      (le16(code + q) & 0xfbf0) != 0xf2c0 || (le16(code + q + 2) & 0x8f00) ||
      !thumb_boundary(boundary, f, q + 4) || le16(code + q + 4) != 0x4478 ||
      !thumb_boundary(boundary, f, q + 6) || !thumb_call(code, q + 6, f->end))
    return 0;
  uint32_t value = (uint32_t)(string - (vm + q + 8));
  if (thumb_imm16(code + q) != value >> 16)
    return 0;
  unsigned low = value & 65535;
  uint32_t original = 0xf240u | ((low >> 12) & 15) | (((low >> 11) & 1) << 10) |
                      (((((low >> 8) & 7) << 12) | (low & 255)) << 16);
  int64_t target;
  int condition;
  if (le32(code + p) != original &&
      (!failure || !thumb_branch(code, p, f->end, &target, &condition) ||
       condition != -1 || thumb_size(code, p) != 4))
    return 0;
  size_t call = q + 6;
  if (failure && !status) {
    if (f->end - call < 6)
      return 0;
    unsigned first = le16(code + call + 4);
    int narrow = (first & 0xf8ff) == 0x2050;
    int wide = f->end - call >= 8 && first == 0xf04f &&
               (le16(code + call + 6) & 0xf0ff) == 0x0050;
    if (!narrow && !wide)
      return 0;
  }
  *diagnostic = (struct thumb_diagnostic){p, call, 4, original,
                                          thumb_call_target(code, vm, call)};
  return 1;
}
static int thumb_literal_diagnostic(const unsigned char *code, uint64_t vm,
                                    const struct function *f,
                                    const unsigned char *boundary, size_t p,
                                    uint64_t string, int failure,
                                    struct thumb_diagnostic *diagnostic) {
  if (f->end - p < 8 || !thumb_boundary(boundary, f, p))
    return 0;
  unsigned op = le16(code + p);
  size_t width = thumb_size(code, p);
  int patched = 0, condition;
  int64_t target;
  if ((op & 0xff00) != 0x4800 &&
      !(op == 0xf8df && !(le16(code + p + 2) & 0xf000))) {
    if (!failure || !thumb_branch(code, p, f->end, &target, &condition) ||
        condition != -1)
      return 0;
    patched = 1;
  }
  size_t call = p + width;
  int pic = le16(code + call) == 0x4478;
  if (pic)
    call += 2;
  if (!thumb_boundary(boundary, f, call) || !thumb_call(code, call, f->end))
    return 0;
  if (failure &&
      (f->end - call < 6 || (le16(code + call + 4) & 0xf8ff) != 0x2050))
    return 0;
  uint32_t value =
      pic ? (uint32_t)(string - (vm + p + width + 4)) : (uint32_t)string;
  uint64_t base = (vm + p + 4) & ~UINT64_C(3);
  size_t matches = 0;
  uint32_t original = 0;
  unsigned limit = width == 2 ? 1020 : 4095;
  for (unsigned imm = 0; imm <= limit; imm += 4) {
    uint64_t pool = base + imm;
    if (pool < vm + f->begin || pool > vm + f->end || vm + f->end - pool < 4 ||
        le32(code + (size_t)(pool - vm)) != value)
      continue;
    uint32_t load = width == 2
                        ? (le32(code + p) & 0xffff0000u) | 0x4800u | (imm / 4)
                        : 0xf8dfu | (imm << 16);
    if (!patched && le32(code + p) != load)
      continue;
    original = load;
    ++matches;
  }
  if (matches != 1)
    return 0;
  *diagnostic = (struct thumb_diagnostic){p, call, width, original,
                                          thumb_call_target(code, vm, call)};
  return 1;
}
/* Verbose-flag reload (ldr; [add pc]; ldr; ldr; [cmp]; b cleanup) at p.
 * Either it follows the loop's branch to the failed log and falls into the
 * passed log, or (3.0-3.2) it ends in a branch to the passed log. */
static int thumb_reload(const unsigned char *code, uint64_t vm,
                        const struct function *f, const unsigned char *boundary,
                        const struct thumb_diagnostic *passed,
                        const struct thumb_diagnostic *failed, int64_t cleanup,
                        size_t p, int jumped) {
  if (!thumb_boundary(boundary, f, p) || (le16(code + p) & 0xf800) != 0x4800)
    return 0;
  unsigned reg = (le16(code + p) >> 8) & 7;
  uint64_t pool = ((vm + p + 4) & ~UINT64_C(3)) + (le16(code + p) & 255) * 4;
  if (pool < vm + f->begin || pool > vm + f->end || vm + f->end - pool < 4)
    return 0;
  size_t previous;
  int64_t destination;
  int condition;
  if (!jumped &&
      (!thumb_previous(code, boundary, f, p, &previous) ||
       !thumb_boundary(boundary, f, previous) ||
       !thumb_branch(code, previous, f->end, &destination, &condition) ||
       condition != -1 || destination != (int64_t)failed->site))
    return 0;
  size_t q = p + 2;
  int pic = le16(code + q) == (0x4478 | reg);
  if (pic != (passed->call - passed->site - passed->width == 2))
    return 0;
  if (pic)
    q += 2;
  if (q >= passed->site || passed->site - q < 6 ||
      le16(code + q) != (0x6800 | (reg << 3) | reg) ||
      le16(code + q + 2) != (0x6800 | (reg << 3) | reg))
    return 0;
  q += 4;
  int compare = le16(code + q) == (0x2800 | (reg << 8));
  if (compare)
    q += 2;
  if (q >= passed->site || !thumb_boundary(boundary, f, q) ||
      !thumb_branch(code, q, f->end, &destination, &condition) ||
      destination != cleanup ||
      (compare ? condition != 0
               : (condition != 16 || (le16(code + q) & 7) != reg)))
    return 0;
  size_t next = q + thumb_size(code, q);
  if (!jumped)
    return next == passed->site;
  return next < passed->site && thumb_boundary(boundary, f, next) &&
         thumb_branch(code, next, f->end, &destination, &condition) &&
         condition == -1 && destination == (int64_t)passed->site;
}
static int thumb_literal_success(const unsigned char *code, uint64_t vm,
                                 const struct function *f,
                                 const unsigned char *boundary,
                                 const struct thumb_diagnostic *passed,
                                 const struct thumb_diagnostic *failed,
                                 size_t *target) {
  size_t after = passed->call + 4;
  int64_t cleanup;
  int condition;
  if (after >= f->end || !thumb_boundary(boundary, f, after) ||
      !thumb_branch(code, after, f->end, &cleanup, &condition) ||
      condition != -1 || cleanup <= (int64_t)failed->call + 6 ||
      cleanup >= (int64_t)f->end ||
      !thumb_boundary(boundary, f, (size_t)cleanup))
    return 0;
  for (int jumped = 0; jumped < 2; ++jumped) {
    size_t begin = jumped || passed->site - f->begin <= 16 ? f->begin
                                                           : passed->site - 16;
    size_t count = 0;
    for (size_t p = begin; p < passed->site; p += 2)
      if (thumb_reload(code, vm, f, boundary, passed, failed, cleanup, p,
                       jumped)) {
        *target = p;
        ++count;
      }
    if (count)
      return count == 1;
  }
  return 0;
}
static int thumb_load(const unsigned char *code, size_t p, unsigned *rd,
                      unsigned *rn, unsigned *immediate) {
  unsigned first = le16(code + p);
  if ((first & 0xf800) == 0x9800) {
    *rd = (first >> 8) & 7;
    *rn = 13;
    *immediate = (first & 255) * 4;
  } else if ((first & 0xf800) == 0x6800) {
    *rd = first & 7;
    *rn = (first >> 3) & 7;
    *immediate = ((first >> 6) & 31) * 4;
  } else if ((first & 0xfff0) == 0xf8d0) {
    *rn = first & 15;
    *rd = le16(code + p + 2) >> 12;
    *immediate = le16(code + p + 2) & 4095;
  } else {
    return 0;
  }
  return *rd < 13 && (*rn == 13 || (*rn < 13 && !*immediate));
}
/* Preserve success-path reloads and flags. */
static int thumb_success(const unsigned char *code, const struct function *f,
                         const unsigned char *boundary,
                         const struct thumb_diagnostic *passed,
                         size_t *target) {
  size_t guard = 0, count = 0;
  unsigned reg = 0;
  size_t begin = passed->site - f->begin > 130 ? passed->site - 130 : f->begin;
  for (size_t p = begin; p < passed->site; p += 2) {
    if (!thumb_boundary(boundary, f, p) || (le16(code + p) & 0xf500) != 0xb100)
      continue;
    int64_t destination;
    int condition;
    if (!thumb_branch(code, p, f->end, &destination, &condition))
      continue;
    if (condition == 16 && p + 2 == passed->site &&
        destination == (int64_t)passed->call + 4) {
      guard = p;
    } else if (condition == 17 && destination == (int64_t)passed->site) {
      size_t q = p + 2;
      unsigned rd, rn, imm;
      while (q < passed->site && thumb_boundary(boundary, f, q) &&
             thumb_load(code, q, &rd, &rn, &imm) && rn == 13)
        q += thumb_size(code, q);
      if (q >= passed->site || !thumb_boundary(boundary, f, q) ||
          !thumb_branch(code, q, f->end, &destination, &condition) ||
          condition != -1 || q + thumb_size(code, q) != passed->site ||
          destination < (int64_t)f->begin || destination >= (int64_t)f->end ||
          !thumb_boundary(boundary, f, (size_t)destination) ||
          (destination >= (int64_t)passed->site &&
           destination <= (int64_t)passed->call))
        continue;
      guard = p;
    } else {
      continue;
    }
    reg = le16(code + p) & 7;
    ++count;
  }
  if (count != 1)
    return 0;
  size_t start = guard, previous = 0;
  unsigned instructions = 0;
  while (thumb_previous(code, boundary, f, start, &previous)) {
    unsigned rd, rn, imm, op = le16(code + previous);
    if (!thumb_boundary(boundary, f, previous) ||
        (!thumb_load(code, previous, &rd, &rn, &imm) &&
         (op & 0xf8ff) != 0x2001))
      break;
    if (++instructions > 6 || guard - previous > 24)
      return 0;
    start = previous;
  }
  unsigned rd, rn, imm;
  if (!instructions || !thumb_load(code, start, &rd, &rn, &imm) || rn != 13 ||
      !thumb_previous(code, boundary, f, start, &previous))
    return 0;
  int64_t branch;
  int condition;
  if (!thumb_call(code, previous, f->end) &&
      !thumb_branch(code, previous, f->end, &branch, &condition))
    return 0;
  unsigned pointers = 0;
  for (size_t p = start; p < guard; p += thumb_size(code, p)) {
    if (thumb_load(code, p, &rd, &rn, &imm)) {
      if (rn == 13) {
        pointers |= 1u << rd;
      } else {
        if (!(pointers & (1u << rn)))
          return 0;
        pointers &= ~(1u << rd);
      }
    } else {
      rd = (le16(code + p) >> 8) & 7;
      pointers &= ~(1u << rd);
    }
  }
  if (!thumb_previous(code, boundary, f, guard, &previous) ||
      !thumb_load(code, previous, &rd, &rn, &imm) || rn == 13 || rd != reg)
    return 0;
  *target = start;
  return 1;
}
static size_t legacy_body_end(const unsigned char *code,
                              const struct function *f) {
  if (f->end - f->begin < 20 || le32(code + f->begin) != 0xaf03b5f0u ||
      le32(code + f->begin + 4) != 0x0d00e92du ||
      (le16(code + f->begin + 8) & 0xff80) != 0xb080)
    return 0;
  for (size_t p = f->begin; f->end - p >= 10; p += thumb_size(code, p))
    if (le32(code + p) == 0x0d18f1a7u && le32(code + p + 4) == 0x0d00e8bdu &&
        le16(code + p + 8) == 0xbdf0)
      return p + 10;
  return 0;
}
/* Unencrypted images (iOS 10 rootfs) with no expected hash are refused before
 * streaming; skip that check so the signature path decides instead. */
static int thumb_no_hash(unsigned char *b, const struct image *im) {
  const unsigned char *code = b + im->text.offset;
  const char *str = "No image hash to compare.  Either the image must be "
                    "encrypted or asr must be passed an expected hash";
  size_t len = strlen(str), start, add, site = 0, width = 0, found = 0;
  uint64_t string = 0;
  for (size_t i = 0; i + len < im->strings.length; ++i)
    if ((i == 0 || b[im->strings.offset + i - 1] == 0) &&
        !memcmp(b + im->strings.offset + i, str, len)) {
      string = im->strings.address + i;
      break;
    }
  if (!string)
    return 0;
  if (thumb_string_add(code, im, string, &start, &add) != 1)
    return error("unrecognized no-hash diagnostic");
  for (size_t p = 0; p + 2 <= im->text.length; p += 2) {
    int64_t target;
    int condition;
    if (!thumb_branch(code, p, im->text.length, &target, &condition) ||
        target != (int64_t)start || condition == -1)
      continue;
    if (condition != 16 &&
        (condition != 0 || p < 2 || (le16(code + p - 2) & 0xf8ff) != 0x2800))
      continue;
    site = p;
    width = condition >= 16 ? 2 : thumb_size(code, p);
    ++found;
  }
  if (found > 1)
    return error("ambiguous no-hash check");
  if (!found) {
    puts("ARMv7 no-hash check not found (already patched)");
    return 0;
  }
  printf("ARMv7 no-hash check\n  file 0x%zx: %0*" PRIx32 " -> nop\n",
         im->text.offset + site, (int)width * 2,
         width == 4 ? le32(code + site) : le16(code + site));
  put16(b + im->text.offset + site, 0xbf00);
  if (width == 4)
    put16(b + im->text.offset + site + 2, 0xbf00);
  return 0;
}
static int armv7(unsigned char *b, const struct image *im) {
  uint64_t failed = 0, passed = 0;
  if (literal(b, &im->strings, "Image failed signature verification",
              &failed) ||
      literal(b, &im->strings, "Image passed signature verification", &passed))
    return -1;
  if (im->text.address % 2 || im->text.offset % 2 || im->text.length % 2)
    return error("unaligned Thumb text");
  const unsigned char *code = b + im->text.offset;
  struct thumb_diagnostic failure = {0}, success = {0};
  const struct function *ff = NULL, *sf = NULL;
  size_t nf = 0, np = 0;
  int (*diagnostic)(const unsigned char *, uint64_t, const struct function *,
                    const unsigned char *, size_t, uint64_t, int,
                    struct thumb_diagnostic *) =
      im->have_functions ? thumb_diagnostic : thumb_literal_diagnostic;
  for (size_t i = 0; i < im->nfunctions; ++i) {
    const struct function *f = &im->bounds[i];
    if (!f->thumb)
      continue;
    size_t end = im->have_functions ? f->end : legacy_body_end(code, f);
    if (!end)
      continue;
    unsigned char *boundary = calloc(f->end - f->begin, 1);
    if (!boundary)
      return error("out of memory");
    if (thumb_boundaries(code, f->begin, end, boundary)) {
      for (size_t p = f->begin; p < end; p += thumb_size(code, p)) {
        if (diagnostic(code, im->text.address, f, boundary, p, failed, 1,
                       &failure)) {
          ff = f;
          ++nf;
        }
        if (diagnostic(code, im->text.address, f, boundary, p, passed, 0,
                       &success)) {
          sf = f;
          ++np;
        }
      }
    }
    free(boundary);
  }
  if (nf != 1 || np != 1 || ff != sf || failure.logger != success.logger)
    return thumb_fallback(b, im, failed, passed)
               ? error("unrecognized or ambiguous Thumb signature diagnostics") : 0;
  unsigned char *boundary = calloc(sf->end - sf->begin, 1);
  if (!boundary)
    return error("out of memory");
  size_t target = 0;
  uint32_t replacement = 0;
  size_t end = im->have_functions ? sf->end : legacy_body_end(code, sf);
  int recognized =
      end && thumb_boundaries(code, sf->begin, end, boundary) &&
      (im->have_functions
           ? thumb_success(code, sf, boundary, &success, &target)
           : thumb_literal_success(code, im->text.address, sf, boundary,
                                   &success, &failure, &target));
  if (recognized && failure.width == 2) {
    int64_t delta = (int64_t)target - (int64_t)failure.site - 4;
    recognized = !(delta % 2) && delta >= -2048 && delta <= 2046;
    replacement = (failure.original & 0xffff0000u) | 0xe000u |
                  ((uint32_t)(delta / 2) & 0x7ff);
  } else if (recognized) {
    recognized = thumb_jump(failure.site, target, &replacement);
  }
  free(boundary);
  if (!recognized)
    return thumb_fallback(b, im, failed, passed)
               ? error("unrecognized Thumb success/cleanup path") : 0;
  uint32_t original = le32(code + failure.site);
  if (original != failure.original && original != replacement)
    return error("unrecognized existing Thumb patch");
  printf("ARMv7%s%s\n  file 0x%zx: %08" PRIx32 " -> %08" PRIx32
         " (target VM 0x%" PRIx64 ")\n",
         im->subtype == 11 ? "s" : "",
         original == replacement ? " (already patched)" : "",
         im->text.offset + failure.site, original, replacement,
         im->text.address + target);
  put32(b + im->text.offset + failure.site, replacement);
  return 0;
}

static void arm64_refs(const unsigned char *b, const struct section *s,
                       uint64_t failed, uint64_t passed, size_t *fail,
                       size_t *pass, size_t *nf, size_t *np) {
  uint64_t value[31] = {0};
  unsigned char valid[31] = {0};
  for (size_t off = 0; off + 4 <= s->length; off += 4) {
    uint32_t op = le32(b + s->offset + off);
    unsigned rd = op & 31, rn = (op >> 5) & 31;
    uint64_t target = 0;
    size_t site = off;
    int found = 0;
    if ((op & 0x7c000000u) == 0x14000000u ||
        (op & 0xff000010u) == 0x54000000u ||
        (op & 0x7e000000u) == 0x34000000u ||
        (op & 0x7e000000u) == 0x36000000u ||
        (op & 0xff000000u) == 0xd6000000u) {
      memset(valid, 0, sizeof(valid));
      continue;
    }
    if (rd == 31)
      continue;
    if ((op & 0x9f000000u) == 0x90000000u) {
      int64_t imm =
          sx(((op >> 29) & 3) | ((uint64_t)((op >> 5) & 0x7ffff) << 2), 21);
      value[rd] = ((s->address + off) & ~UINT64_C(4095)) + imm * 4096;
      valid[rd] = 1;
      continue;
    } else if ((op & 0x9f000000u) == 0x10000000u) {
      target =
          s->address + off +
          sx(((op >> 29) & 3) | ((uint64_t)((op >> 5) & 0x7ffff) << 2), 21);
      found = 1;
    } else if ((op & 0xff800000u) == 0x91000000u) {
      if (rn != 31 && valid[rn]) {
        target = value[rn] + ((uint64_t)((op >> 10) & 4095)
                              << ((op & (1u << 22)) ? 12 : 0));
        found = 1;
      }
    } else if ((op & 0xffc00000u) == 0xf9400000u) {
      if (rn != 31 && valid[rn] && ((op >> 10) & 4095)) {
        target = value[rn] + ((uint64_t)((op >> 10) & 4095) << 3);
        found = 1;
      }
    } else if ((op & 0xff000000u) == 0x58000000u) {
      target = s->address + off + sx((op >> 5) & 0x7ffff, 19) * 4;
      found = 1;
    }
    valid[rd] = found;
    value[rd] = target;
    if (!found)
      continue;
    /* Patch adjacent ADRP/ADD pairs at the ADRP. */
    if ((op & 0xffc00000u) == 0x91000000u && rd == rn && off >= 4) {
      uint32_t previous = le32(b + s->offset + off - 4);
      if ((previous & 0x9f00001fu) == (0x90000000u | rn))
        site -= 4;
    }
    if (target == failed) {
      *fail = site;
      ++*nf;
    }
    if (target == passed) {
      *pass = site;
      ++*np;
    }
    /* Track load addresses, not loaded values. */
    if ((op & 0xffc00000u) == 0xf9400000u || (op & 0xff000000u) == 0x58000000u)
      valid[rd] = 0;
  }
}
static int64_t arm64_target(size_t p, uint32_t op) {
  return (int64_t)p + sx(op & 0x3ffffff, 26) * 4;
}
static int arm64_log(const unsigned char *code, size_t p, size_t end,
                     int patched, uint64_t string, int64_t *logger) {
  if (p > end || end - p < 12)
    return 0;
  uint32_t first = le32(code + p), second = le32(code + p + 4),
           call = le32(code + p + 8);
  int adr = (first & 0x9f00001fu) == 0x10000000u,
      adrp = (first & 0x9f00001fu) == 0x90000000u;
  if (patched) {
    if ((first & 0xfc000000u) != 0x14000000u)
      return 0;
    adr = second == 0xd503201fu;
    adrp = (second & 0xffc003ffu) == 0x91000000u &&
           ((second >> 10) & 4095) == (string & 4095);
  }
  if ((!adr || second != 0xd503201fu) &&
      (!adrp || (second & 0xffc003ffu) != 0x91000000u))
    return 0;
  if ((call & 0xfc000000u) != 0x94000000u)
    return 0;
  *logger = arm64_target(p + 8, call);
  return 1;
}
static int arm64_error_status(const unsigned char *code, size_t p, size_t end) {
  if (p > end || end - p < 4)
    return 0;
  /* Some builds set the stream-open flag first. */
  uint32_t first = le32(code + p);
  if ((first & 0xffffffe0u) == 0x52800020u) {
    p += 4;
    if (end - p < 4 || (first & 31) == (le32(code + p) & 31))
      return 0;
  }
  return (le32(code + p) & 0xffffffe0u) == 0x52800a00u;
}
static int arm64(unsigned char *b, const struct image *im) {
  uint64_t failed = 0, passed = 0;
  if (literal(b, &im->strings, "Image failed signature verification",
              &failed) ||
      literal(b, &im->strings, "Image passed signature verification", &passed))
    return -1;
  const struct section *s = &im->text;
  const unsigned char *code = b + s->offset;
  size_t fail = 0, pass = 0, nf = 0, np = 0, site = 0, count = 0;
  arm64_refs(b, s, failed, passed, &fail, &pass, &nf, &np);
  if (np != 1 || nf > 1)
    return error("unrecognized or ambiguous ARM64 signature references");
  const struct function *success = function_at(im, pass);
  int64_t logger = 0, failure_logger = 0;
  if (!success || !arm64_log(code, pass, success->end, 0, passed, &logger))
    return error("unrecognized ARM64 success diagnostic");
  int already = 0, helper = 0;
  if (nf == 1) {
    const struct function *failure = function_at(im, fail);
    if (!failure ||
        !arm64_log(code, fail, failure->end, 0, failed, &failure_logger) ||
        failure_logger != logger)
      return error("unrecognized ARM64 failure diagnostic");
    if (failure == success) {
      if (!arm64_error_status(code, fail + 12, failure->end))
        return error("unrecognized ARM64 signature error status");
      site = fail;
      count = 1;
    } else {
      /* Patch the caller; the helper has its own stack frame. */
      helper = 1;
      if (fail - failure->begin > 32)
        return error("unrecognized ARM64 failure helper");
      for (size_t p = 0; p + 4 <= s->length; p += 4) {
        uint32_t op = le32(code + p);
        int original = (op & 0xfc000000u) == 0x94000000u &&
                       arm64_target(p, op) == (int64_t)failure->begin;
        int patched = (op & 0xfc000000u) == 0x14000000u &&
                      arm64_target(p, op) == (int64_t)pass &&
                      arm64_error_status(code, p + 4, success->end);
        if (!original && !patched)
          continue;
        if (function_at(im, p) != success ||
            !arm64_error_status(code, p + 4, success->end))
          return error("unrecognized ARM64 failure-helper caller");
        site = p;
        already = patched;
        ++count;
      }
    }
  } else {
    for (size_t p = 0; p + 4 <= s->length; p += 4) {
      uint32_t op = le32(code + p);
      if ((op & 0xfc000000u) != 0x14000000u ||
          arm64_target(p, op) != (int64_t)pass)
        continue;
      if (function_at(im, p) != success)
        return error("unsafe existing ARM64 patch crosses function boundaries; "
                     "use original ASR");
      if (!arm64_log(code, p, success->end, 1, failed, &failure_logger) ||
          failure_logger != logger ||
          !arm64_error_status(code, p + 12, success->end))
        continue;
      site = p;
      already = 1;
      ++count;
    }
  }
  if (count != 1 || site == pass)
    return error("unrecognized or ambiguous ARM64 signature verification");
  int64_t delta = (int64_t)pass - (int64_t)site;
  if (delta % 4 || delta < -(INT64_C(1) << 27) || delta >= (INT64_C(1) << 27))
    return error("ARM64 branch out of range");
  uint32_t branch = 0x14000000u | ((uint32_t)(delta / 4) & 0x3ffffff);
  printf("ARM64 %s%s\n  file 0x%zx: %08" PRIx32 " -> %08" PRIx32
         " (target VM 0x%" PRIx64 ")\n",
         helper ? "failure helper" : "inline",
         already ? " (already patched)" : "", s->offset + site,
         le32(code + site), branch, s->address + pass);
  put32(b + s->offset + site, branch);
  return 0;
}
static int write_atomic(const char *path, const unsigned char *b, size_t n,
                        mode_t mode) {
  size_t len = strlen(path);
  if (len > SIZE_MAX - 12)
    return error("output path too long");
  char *temp = malloc(len + 12);
  if (!temp)
    return error("out of memory");
  snprintf(temp, len + 12, "%s.tmp.XXXXXX", path);
  int fd = mkstemp(temp), result = -1;
  if (fd < 0) {
    perror("create output temporary file");
    free(temp);
    return -1;
  }
  FILE *fp = fdopen(fd, "wb");
  if (!fp) {
    perror("open output stream");
    close(fd);
    goto done;
  }
  int bad = fwrite(b, 1, n, fp) != n;
  if (!bad && fflush(fp))
    bad = 1;
  if (!bad && fchmod(fd, mode & 0777))
    bad = 1;
  if (!bad && fsync(fd))
    bad = 1;
  if (fclose(fp))
    bad = 1;
  if (bad) {
    perror("write output");
    goto done;
  }
  if (rename(temp, path)) {
    perror("rename output");
    goto done;
  }
  result = 0;
done:
  if (result)
    unlink(temp);
  free(temp);
  return result;
}
int main(int argc, char **argv) {
  int dry = argc > 1 && !strcmp(argv[1], "--dry-run");
  if ((!dry && argc != 3) || (dry && argc != 3 && argc != 4)) {
    fprintf(
        stderr,
        "Usage: %s ASR Patched_ASR\n       %s --dry-run ASR [Patched_ASR]\n",
        argv[0], argv[0]);
    return 1;
  }
  const char *input = argv[1 + dry];
  int input_fd = open(input, O_RDONLY | O_NONBLOCK);
  if (input_fd < 0) {
    perror(input);
    return 1;
  }
  FILE *fp = fdopen(input_fd, "rb");
  if (!fp) {
    perror(input);
    close(input_fd);
    return 1;
  }
  struct stat st;
  if (fstat(fileno(fp), &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      st.st_size > 128 * 1024 * 1024) {
    error("input must be a nonempty regular file of at most 128 MiB");
    fclose(fp);
    return 1;
  }
  size_t n = (size_t)st.st_size;
  unsigned char *b = malloc(n);
  if (!b) {
    error("out of memory");
    fclose(fp);
    return 1;
  }
  int bad = fread(b, 1, n, fp) != n;
  if (!bad && fgetc(fp) != EOF)
    bad = 1;
  if (ferror(fp))
    bad = 1;
  if (fclose(fp))
    bad = 1;
  if (bad) {
    error("could not read complete input");
    free(b);
    return 1;
  }
  struct image im = {0};
  int result = parse(b, n, &im);
  if (!result && !(im.cpu == 12 && im.subtype == 6))
    result = function_starts(b, &im);
  if (!result)
    result = im.cpu != 12       ? arm64(b, &im)
             : im.subtype == 12 ? watch(b, &im)
             : im.subtype == 6  ? armv6(b, &im)
                                : armv7(b, &im);
  if (!result && im.cpu == 12 && im.subtype != 6 && im.subtype != 12)
    result = thumb_no_hash(b, &im);
  if (!result && !dry)
    result = write_atomic(argv[2], b, n, st.st_mode);
  if (!result)
    puts(dry ? "Dry run: no output written." : "Patched ASR written.");
  free(im.bounds);
  free(b);
  return result ? 1 : 0;
}
