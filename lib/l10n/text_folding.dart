// SPDX-License-Identifier: MPL-2.0

/// Letters people often type without their accent, by plain letter.
const _accentedLetters = {
  'a': 'àáâãäåāăąǎạảấầẩẫậắằẳẵặ',
  'ae': 'æ',
  'b': 'ɓ',
  'c': 'çćĉċč',
  'd': 'ďđðɗ',
  'e': 'èéêëēĕėęěẹẻẽếềểễệə',
  'g': 'ĝğġģ',
  'h': 'ĥħ',
  'i': 'ìíîïĩīĭįıỉị',
  'j': 'ĵ',
  'k': 'ķƙ',
  'l': 'ĺļľŀł',
  'n': 'ñńņňŋǹ',
  'o': 'òóôõöøōŏőơọỏốồổỗộớờởỡợ',
  'oe': 'œ',
  'r': 'ŕŗř',
  's': 'śŝşšșṣ',
  'ss': 'ß',
  't': 'ţťŧț',
  'th': 'þ',
  'u': 'ùúûüũūŭůűųưụủứừửữự',
  'w': 'ŵ',
  'y': 'ýÿŷỳỵỷỹƴ',
  'z': 'źżž',
  'α': 'ά',
  'ε': 'έ',
  'η': 'ή',
  'ι': 'ίϊΐ',
  'ο': 'ό',
  'υ': 'ύϋΰ',
  'ω': 'ώ',
  'е': 'ё',
  // Alef, written with or without its hamza or madda.
  '\u0627': '\u0622\u0623\u0625',
  // The keyboard gives one hyphen and one apostrophe; a space replaces both.
  ' ': '-\u2010\u2011\u2013\u2014\'\u2018\u2019\u02bb\u02bc',
};

final _plainLetters = {
  for (final MapEntry(key: plain, value: letters) in _accentedLetters.entries)
    for (final rune in letters.runes) rune: plain,
};

/// Combining accents, Arabic vowel signs and invisible characters.
bool _isIgnored(int rune) =>
    (rune >= 0x300 && rune <= 0x36f) ||
    (rune >= 0x64b && rune <= 0x655) ||
    (rune >= 0x200b && rune <= 0x200f);

/// [text] in lower case, without its accents: `États-Unis` is `etats unis`.
String foldText(String text) {
  final folded = StringBuffer();
  for (final rune in text.toLowerCase().runes) {
    if (_isIgnored(rune)) continue;
    folded.write(_plainLetters[rune] ?? String.fromCharCode(rune));
  }
  return folded.toString();
}

final _wordSeparator = RegExp(r'[\s().,/·・（]');
final _latinLetter = RegExp('[a-z]');
final _shortLatin = RegExp(r'^[a-z]{1,2}$');

/// Whether [query] has too few letters to look for it inside words: `us` is
/// in the name of a country out of five.
bool isShortQuery(String query) => _shortLatin.hasMatch(query);

/// Whether [query] is written with letters that separate their words.
bool isLatinQuery(String query) => _latinLetter.hasMatch(query);

/// How well [name] answers [query], both from [foldText]: 0 for the whole
/// name, 1 for the start of a word, 2 for any other part, null for none.
int? matchRank(String name, String query) {
  if (name == query) return 0;
  var start = name.indexOf(query);
  if (start < 0) return null;
  for (; start >= 0; start = name.indexOf(query, start + 1)) {
    if (start == 0 || _wordSeparator.hasMatch(name[start - 1])) return 1;
  }
  return isShortQuery(query) ? null : 2;
}

/// Alphabets whose order is not the one of the plain letters: the accented
/// letters come last, or the character codes do not follow the alphabet.
const _alphabets = {
  'sv': 'abcdefghijklmnopqrstuvwxyzåäö',
  'fi': 'abcdefghijklmnopqrstuvwxyzåäö',
  'da': 'abcdefghijklmnopqrstuvwxyzæøå',
  'nb': 'abcdefghijklmnopqrstuvwxyzæøå',
  'et': 'abcdefghijklmnopqrsšzžtuvwõäöüxy',
  'uk': 'абвгґдеєжзиіїйклмнопрстуфхцчшщьюя',
  'sr': 'абвгдђежзијклљмнњопрстћуфхцчџш',
  'kk': 'аәбвгғдеёжзийкқлмнңоөпрстуұүфхһцчшщъыіьэюя',
  'fa': 'ابپتثجچحخدذرزژسشصضطظعغفقکگلمنوهی',
  'ur': 'ابپتٹثجچحخدڈذرڑزژسشصضطظعغفقکگلمنںوہھءیے',
  'ps': 'ابپتټثجځچڅحخدډذرړزژږسشښصضطظعغفقکګگلمنڼوهيېیۍئ',
};

/// Sorts [text] where the readers of [language], a catalog code, look for
/// it. Elsewhere an accented letter stays beside its plain letter.
String alphabeticalKey(String text, String language) {
  final alphabet = _alphabets[language];
  if (alphabet == null) return foldText(text);
  final key = StringBuffer();
  for (final rune in text.toLowerCase().runes) {
    final letter = String.fromCharCode(rune);
    final plain = alphabet.contains(letter) ? letter : foldText(letter);
    for (final unit in plain.codeUnits) {
      final position = alphabet.codeUnits.indexOf(unit);
      // After the space and the punctuation.
      key.writeCharCode(position < 0 ? unit : 0x100 + position);
    }
  }
  return key.toString();
}
