import type { SVGProps } from 'react'

export function NanoWafLogo({ className = 'size-7', ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      xmlns='http://www.w3.org/2000/svg'
      viewBox='0 0 128 128'
      fill='none'
      aria-label='NanoWAF'
      className={className}
      {...props}
    >
      <path
        fill='currentColor'
        fillRule='evenodd'
        d='M 54.50 21.04 L 54.50 6.00 L 73.50 6.00 L 73.50 21.04 L 81.68 21.32 L 87.66 26.90 L 98.29 16.27 L 111.73 29.71 L 101.10 40.34 L 106.68 46.32 L 106.96 54.50 L 122.00 54.50 L 122.00 73.50 L 106.96 73.50 L 106.68 81.68 L 101.10 87.66 L 111.73 98.29 L 98.29 111.73 L 87.66 101.10 L 81.68 106.68 L 73.50 106.96 L 73.50 122.00 L 54.50 122.00 L 54.50 106.96 L 46.32 106.68 L 40.34 101.10 L 29.71 111.73 L 16.27 98.29 L 26.90 87.66 L 21.32 81.68 L 21.04 73.50 L 6.00 73.50 L 6.00 54.50 L 21.04 54.50 L 21.32 46.32 L 26.90 40.34 L 16.27 29.71 L 29.71 16.27 L 40.34 26.90 L 46.32 21.32 Z M 38 38 H 50 L 78 72 V 38 H 90 V 90 H 78 L 50 56 V 90 H 38 Z'
      />
      <polygon fill='#ea580c' points='49.5,38 56.5,38 78,64.1 78,72.5' />
    </svg>
  )
}
