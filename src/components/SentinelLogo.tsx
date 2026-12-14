import React from 'react';

interface SentinelLogoProps {
  variant?: 'dark' | 'light';
  size?: number;
  compact16?: boolean;
  className?: string;
}

export const SentinelLogo: React.FC<SentinelLogoProps> = ({
  variant = 'dark',
  size = 36,
  compact16 = false,
  className = '',
}) => {
  if (compact16 || size <= 20) {
    return (
      <svg
        width={size}
        height={size}
        viewBox="0 0 16 16"
        fill="none"
        className={className}
        aria-hidden="true"
      >
        <path
          d="M8 1L2 3.2V7.8C2 11.4 4.5 14.3 8 15.2C11.5 14.3 14 11.4 14 7.8V3.2L8 1Z"
          fill={variant === 'dark' ? '#080E18' : '#F2F6FC'}
          stroke={variant === 'dark' ? '#8CA1BC' : '#101B2B'}
          strokeWidth="1.2"
        />
        <path
          d="M4 7.8C5.2 6.2 6.5 5.5 8 5.5C9.5 5.5 10.8 6.2 12 7.8C10.8 9.4 9.5 10.1 8 10.1C6.5 10.1 5.2 9.4 4 7.8Z"
          fill={variant === 'dark' ? '#20CFFF' : '#0099C7'}
        />
        <circle cx="8" cy="7.8" r="1.4" fill={variant === 'dark' ? '#080E18' : '#F2F6FC'} />
      </svg>
    );
  }

  const uid = variant === 'dark' ? 'sxDark' : 'sxLight';

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 128 128"
      fill="none"
      className={className}
      aria-label="SENTINEL X SECURITY Emblem"
    >
      <defs>
        <linearGradient id={`${uid}-bg`} x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor={variant === 'dark' ? '#15243A' : '#F2F6FC'} />
          <stop offset="100%" stopColor={variant === 'dark' ? '#080E18' : '#DCE6F2'} />
        </linearGradient>
        <linearGradient id={`${uid}-rim`} x1="16" y1="8" x2="112" y2="120" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor={variant === 'dark' ? '#E2EAF4' : '#101B2B'} />
          <stop offset="50%" stopColor={variant === 'dark' ? '#8CA1BC' : '#264166'} />
          <stop offset="100%" stopColor="#D4AF37" />
        </linearGradient>
      </defs>
      <path
        d="M64 8L18 25V60C18 89.5 37.6 113.8 64 121C90.4 113.8 110 89.5 110 60V25L64 8Z"
        fill={`url(#${uid}-bg)`}
        stroke={`url(#${uid}-rim)`}
        strokeWidth="4.5"
      />
      <path
        d="M64 17L27 31V60C27 83.8 43 103.6 64 110.2C85 103.6 101 83.8 101 60V31L64 17Z"
        stroke={variant === 'dark' ? '#20CFFF' : '#0099C7'}
        strokeOpacity="0.3"
        strokeWidth="1.5"
      />
      {/* Circuit traces */}
      <path
        d="M35 42H46L52 48M93 42H82L76 48M38 82H49L55 76M90 82H79L73 76"
        stroke={variant === 'dark' ? '#20CFFF' : '#0099C7'}
        strokeOpacity="0.45"
        strokeWidth="1.8"
        strokeLinecap="round"
      />
      <circle cx="35" cy="42" r="2.2" fill={variant === 'dark' ? '#20CFFF' : '#0099C7'} />
      <circle cx="93" cy="42" r="2.2" fill={variant === 'dark' ? '#20CFFF' : '#0099C7'} />
      <circle cx="38" cy="82" r="2.2" fill="#D4AF37" />
      <circle cx="90" cy="82" r="2.2" fill="#D4AF37" />
      {/* Sentinel Guardian Eagle Wings */}
      <path
        d="M33 48L49 41L64 53L79 41L95 48L84 62L64 49L44 62L33 48Z"
        fill={variant === 'dark' ? '#C8D6E8' : '#101B2B'}
        fillOpacity="0.92"
      />
      <path d="M48 34L64 26L80 34L64 44L48 34Z" fill="#D4AF37" />
      {/* Central Digital Eye */}
      <path
        d="M38 66C45.5 55.5 54.5 51 64 51C73.5 51 82.5 55.5 90 66C82.5 76.5 73.5 81 64 81C54.5 81 45.5 76.5 38 66Z"
        fill={variant === 'dark' ? '#080E18' : '#101B2B'}
        stroke={variant === 'dark' ? '#20CFFF' : '#0099C7'}
        strokeWidth="3"
      />
      <circle cx="64" cy="66" r="8.5" fill={variant === 'dark' ? '#20CFFF' : '#0099C7'} />
      <circle cx="64" cy="66" r="3.6" fill={variant === 'dark' ? '#080E18' : '#F2F6FC'} />
      <circle cx="66.5" cy="63.5" r="1.4" fill="#F2F6FC" />
      {/* Lower X Chevron */}
      <path
        d="M51 87L64 97L77 87"
        stroke="#D4AF37"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
};
