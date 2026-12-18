import Image from "next/image";

// Copper traces connect the link to a field of contact pads.
function Traces() {
  return (
    <g fill="none" stroke="url(#trace)" strokeWidth="1.1">
      <path d="M-10 110h90l85 85h60M58 88h40l103 103M126 68v29l72 72h42M160 102l56 56h50M178 32v66l88 88M200 62v36l82 82M224 12v98l48 48M246 87v24l50 50M265 56v52l32 32M281 10v90M301 62v122" />
      <path d="M-5 151h93l71 71h81M80 165l69 69h82M-4 184h79l73 73h52M48 220h31l54 54h79M0 243h76l47 47h92M95 282l25 25h90M25 321h152M56 340h45l7-7h72M-8 385h72l39-39h87M115 360h105M44 414h29l39-39h74M56 487l97-97h50M108 463l57-57h50M138 521l97-97h66M166 523l83-83h45M215 530l43-43v-21l26-26M265 534v-46l34-34M290 548v-64" />
      {[
        [58, 88],
        [126, 68],
        [160, 102],
        [178, 32],
        [200, 62],
        [224, 12],
        [246, 87],
        [265, 56],
        [301, 62],
        [80, 165],
        [48, 220],
        [95, 282],
        [25, 321],
        [56, 340],
        [115, 360],
        [44, 414],
        [56, 487],
        [108, 463],
        [138, 521],
        [166, 523],
        [215, 530],
        [265, 534],
        [290, 484],
      ].map(([x, y]) => (
        <circle
          cx={x}
          cy={y}
          fill="var(--color-fd-background)"
          key={`${x}-${y}`}
          r={3}
        />
      ))}
    </g>
  );
}

export function LinkArt() {
  return (
    <div aria-hidden className="link-art">
      <svg aria-hidden="true" viewBox="0 0 620 560">
        <defs>
          <radialGradient cx="80%" cy="53%" id="trace" r="70%">
            <stop stopColor="currentColor" stopOpacity=".95" />
            <stop offset=".6" stopColor="currentColor" stopOpacity=".42" />
            <stop offset="1" stopColor="currentColor" stopOpacity=".1" />
          </radialGradient>
          <pattern
            height="16"
            id="matrix"
            patternUnits="userSpaceOnUse"
            width="16"
          >
            <circle cx="6" cy="8" fill="currentColor" opacity=".29" r=".95" />
          </pattern>
        </defs>
        <path d="M0 0h620v560H0z" fill="url(#matrix)" />
        <Traces />
        <g transform="rotate(180 310 280)">
          <Traces />
        </g>
        <path
          d="M215 117H405L475 187V373L405 443H215L145 373V187Z"
          fill="var(--color-fd-background)"
          stroke="currentColor"
          strokeOpacity=".5"
        />
        <path
          d="M210 106H410L486 182V378L410 454H210L134 378V182Z"
          fill="none"
          stroke="currentColor"
          strokeOpacity=".25"
        />
        <g fill="currentColor">
          {[
            [126, 68],
            [48, 220],
            [115, 360],
            [265, 56],
            [108, 463],
            [540, 395],
            [442, 528],
            [324, 52],
            [460, 458],
            [564, 220],
            [76, 243],
            [122, 290],
            [508, 105],
          ].map(([x, y]) => (
            <circle cx={x} cy={y} key={x} r="2.6" />
          ))}
        </g>
      </svg>
      <Image
        alt=""
        height={1280}
        preload
        src="/link.webp"
        unoptimized
        width={1280}
      />
    </div>
  );
}
