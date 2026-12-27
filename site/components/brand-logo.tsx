import Image from "next/image";
import mono from "../../packaging/brand/assets/chain-mark-mono.svg";
import white from "../../packaging/brand/assets/chain-mark-white.svg";

export function Logo() {
  return (
    <span className="brand">
      <Image
        alt=""
        className="dark:hidden"
        height={32}
        src={mono}
        unoptimized
        width={32}
      />
      <Image
        alt=""
        className="hidden dark:block"
        height={32}
        src={white}
        unoptimized
        width={32}
      />
      Chain
    </span>
  );
}
