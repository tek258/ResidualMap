// Sayılara Türkçe ek getirme: 19'u, 6'sı, 30'u... Ek, sayının okunuşundaki son sözcüğe göre seçilir.
const SON_SOZCUK: [number, string][] = [
  [1_000_000, "milyon"], [1000, "bin"], [100, "yüz"], [90, "doksan"], [80, "seksen"], [70, "yetmiş"],
  [60, "altmış"], [50, "elli"], [40, "kırk"], [30, "otuz"], [20, "yirmi"], [10, "on"],
];
const BIRLER = ["sıfır", "bir", "iki", "üç", "dört", "beş", "altı", "yedi", "sekiz", "dokuz"];

function sonSozcuk(n: number): string {
  n = Math.abs(Math.round(n));
  if (n % 10) return BIRLER[n % 10];
  for (const [deger, ad] of SON_SOZCUK) if (n % deger === 0 && n >= deger) return ad;
  return BIRLER[0];
}

function ekUnlusu(sozcuk: string): string {
  const u = [...sozcuk].reverse().find((h) => "aeıioöuü".includes(h)) ?? "e";
  return { a: "ı", ı: "ı", e: "i", i: "i", o: "u", u: "u", ö: "ü", ü: "ü" }[u]!;
}

/** İyelik eki: "36 yolun 19'u", "36 yolun 6'sı". */
export function iyelik(n: number): string {
  const s = sonSozcuk(n);
  const sesliyleBiter = "aeıioöuü".includes(s.at(-1)!);
  return `${n}'${sesliyleBiter ? "s" : ""}${ekUnlusu(s)}`;
}
