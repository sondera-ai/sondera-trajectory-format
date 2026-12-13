<script lang="ts" module>
	import { tv, type VariantProps } from 'tailwind-variants';
	import type { HTMLAnchorAttributes, HTMLButtonAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	/**
	 * Button — mirrors Radix Themes / Whop button system.
	 *
	 *   primary     flat solid — bg-9 at rest, bg-10 on hover, brightness filter on press
	 *               (Whop's `solid` variant). No shadows, no glow. Color does the work.
	 *   secondary   neutral surface w/ subtle inset hairline (Whop's `surface`)
	 *   outline     transparent w/ hairline ring
	 *   ghost       no chrome until hover
	 *   destructive coral solid
	 *   link        inline anchor styling
	 *
	 *   active=true (controlled-toggle prop) flips to the pressed look without depending on :active.
	 */
	export const buttonVariants = tv({
		base: [
			'relative inline-flex shrink-0 select-none items-center justify-center',
			'whitespace-nowrap font-sans font-medium tracking-[0.01em] [text-box:trim-both_cap_alphabetic]',
			'transition-[background-color,color,filter,box-shadow] duration-(--dur-fast) ease-(--ease-standard)',
			'outline-none focus-ring',
			'disabled:pointer-events-none disabled:opacity-50',
			'[&_svg]:shrink-0 [&_svg]:opacity-90'
		],
		variants: {
			variant: {
				primary: [
					'bg-brand-electric text-fg-inverse shadow-(--btn-primary-shadow)',
					'hover:bg-brand-tactile hover:shadow-(--btn-primary-shadow-hover)',
					'active:bg-brand-tactile active:shadow-(--btn-primary-shadow-active) active:[filter:var(--btn-primary-active-filter)]',
					'data-[active=true]:bg-brand-tactile data-[active=true]:shadow-(--btn-primary-shadow-active) data-[active=true]:[filter:var(--btn-primary-active-filter)]'
				],
				/* The `light:` overrides on the solid fills are not decoration: the dark
				   hover steps UP the elev ramp (lighter = closer), but light surfaces
				   flatten to white by level 3, so the same class would be a no-op there.
				   `--well` is the recessed surface in both themes, so the light hover
				   reads as a step DOWN from the card the way the dark one reads as a
				   step up. Transparent-at-rest variants use the theme-aware
				   `element-hover` wash instead and need no override. */
				secondary: [
					'bg-card text-foreground',
					'shadow-[inset_0_0_0_1px_var(--border)]',
					'hover:bg-elev-6 light:hover:bg-well hover:shadow-[inset_0_0_0_1px_var(--border-strong)]',
					'active:bg-elev-6 light:active:bg-well',
					'data-[active=true]:bg-elev-6 light:data-[active=true]:bg-well data-[active=true]:text-foreground'
				],
				outline: [
					'bg-transparent text-foreground',
					'shadow-[inset_0_0_0_1px_var(--border)]',
					'hover:bg-element-hover hover:shadow-[inset_0_0_0_1px_var(--border-strong)]',
					'data-[active=true]:bg-element-active'
				],
				ghost: [
					'bg-transparent text-fg-muted',
					'hover:bg-element-hover hover:text-foreground',
					'data-[active=true]:bg-brand-electric/12 data-[active=true]:text-brand-electric'
				],
				destructive: [
					'bg-accent-coral text-fg-inverse',
					'hover:bg-accent-coral/90',
					'active:[filter:var(--btn-primary-active-filter)]'
				],
				link: [
					'bg-transparent text-brand-electric underline-offset-4 hover:underline',
					'h-auto px-0 py-0 rounded-none'
				]
			},
			size: {
				/* The 28px house height (Linear-class density — it matches the
				   app's 28px panel rows): md 28px is THE control height and
				   matches Input, Search, and Toggle, so a button beside a field
				   always aligns. sm 24px for dense chrome, xs 20px for
				   inline-in-row actions, lg 36px for hero/marketing moments. */
				xs: 'h-5 gap-1 rounded-sm px-1.5 text-2xs [&_svg]:size-3',
				sm: 'h-6 gap-1 rounded-md px-2 text-xs [&_svg]:size-3.5',
				md: 'h-7 gap-1.5 rounded-md px-2.5 text-sm [&_svg]:size-4',
				lg: 'h-9 gap-2 rounded-lg px-4 text-base [&_svg]:size-5',
				icon: 'size-7 gap-0 rounded-md p-0 [&_svg]:size-4',
				'icon-sm': 'size-6 gap-0 rounded-md p-0 [&_svg]:size-3.5'
			}
		},
		defaultVariants: {
			variant: 'secondary',
			size: 'md'
		}
	});

	export type ButtonVariant = NonNullable<VariantProps<typeof buttonVariants>['variant']>;
	export type ButtonSize = NonNullable<VariantProps<typeof buttonVariants>['size']>;

	export type ButtonProps = {
		variant?: ButtonVariant;
		size?: ButtonSize;
		active?: boolean;
		loading?: boolean;
		href?: string;
		children?: Snippet;
		class?: string;
	} & Omit<HTMLButtonAttributes, 'class'> &
		Omit<HTMLAnchorAttributes, 'class'>;
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	let {
		variant = 'secondary',
		size = 'md',
		active = false,
		loading = false,
		href,
		class: className,
		disabled,
		children,
		...rest
	}: ButtonProps = $props();
</script>

{#if href}
	<a
		{href}
		class={cn(buttonVariants({ variant, size }), className)}
		data-active={active ? 'true' : undefined}
		{...rest}>{@render children?.()}</a
	>
{:else}
	<button
		class={cn(buttonVariants({ variant, size }), className)}
		data-active={active ? 'true' : undefined}
		disabled={disabled || loading}
		{...rest}
	>
		{#if loading}
			<span
				class="inline-block size-3.5 animate-spin rounded-full border-2 border-current border-r-transparent"
				aria-hidden="true"
			></span>
		{/if}
		{@render children?.()}
	</button>
{/if}
