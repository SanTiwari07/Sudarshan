import colors from 'tailwindcss/colors';

/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // No yellow anywhere. Warning / medium / suspicious tones used to be
        // amber, which read as a generic template colour and washed out on
        // white. Remapping the palette here moves every one of those call
        // sites to violet at once and keeps them consistent.
        amber: colors.violet,
        yellow: colors.violet,
        // Bank navy in place of the stock Tailwind blue. Every link, button and
        // focus ring already says `blue-*`, so changing the ramp changes them all.
        blue: {
          50: '#eef3fa', 100: '#dbe6f4', 200: '#b9cde8', 300: '#8aaad6', 400: '#5580bd',
          500: '#2f61a5', 600: '#1f4e8c', 700: '#173f75', 800: '#12325e', 900: '#0d2546', 950: '#081830',
        },
        // The one accent. It marks where you are and nothing else.
        saffron: { DEFAULT: '#e8741e', soft: '#fdf1e7' },
        surface: {
          page: 'var(--surface-page)',
          card: 'var(--surface-card)',
          secondary: 'var(--surface-secondary)',
          active: 'var(--surface-active)',
          hover: 'var(--surface-hover)',
          input: 'var(--surface-input)',
        }
      },
      // Small corners: this is a case file, not a set of floating tiles.
      borderRadius: {
        sm: '2px', DEFAULT: '3px', md: '4px', lg: '5px', xl: '6px', '2xl': '8px', '3xl': '10px',
      },
      // Base scale bumped one step up across the board. The console is read on
      // projectors and shared screens, not just at a desk, and the previous
      // 12/14/16 rhythm was too tight for that. Everything here is +1 to +2px.
      fontSize: {
        xs: ['0.8125rem', { lineHeight: '1.125rem' }],   // 13px
        sm: ['0.9375rem', { lineHeight: '1.375rem' }],   // 15px
        base: ['1.0625rem', { lineHeight: '1.625rem' }], // 17px
        lg: ['1.1875rem', { lineHeight: '1.8125rem' }],  // 19px
        xl: ['1.3125rem', { lineHeight: '1.875rem' }],   // 21px
        '2xl': ['1.5625rem', { lineHeight: '2.125rem' }],// 25px
        '3xl': ['1.9375rem', { lineHeight: '2.375rem' }],// 31px
        '4xl': ['2.375rem', { lineHeight: '2.625rem' }], // 38px
        '5xl': ['3.125rem', { lineHeight: '1' }],        // 50px
        '6xl': ['3.875rem', { lineHeight: '1' }],        // 62px
      },
      fontFamily: {
        sans: ['IBM Plex Sans', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        // An alias of the body face. Hierarchy comes from weight, size and colour.
        display: ['IBM Plex Sans', 'system-ui', 'sans-serif'],
        mono: ['IBM Plex Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
}
