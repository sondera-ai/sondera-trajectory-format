<script lang="ts" module>
	import { tv, type VariantProps } from 'tailwind-variants';
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	/**
	 * Badge — labels for status, counts, and category.
	 *
	 * Typography follows one discipline: a badge that reads as a WORD (status /
	 * category — "Active", "Escalate") is sans; a badge that carries a VALUE/ID
	 * (policy-17, a count, 47ms) is mono + tabular-nums. The `chip` shape flips the
	 * label to mono for exactly those technical refs; `rounded` and `dot` stay sans.
	 *
	 *   shape:    rounded → rounded-md / 6px, sans (status, generic word labels — DEFAULT)
	 *             chip    → rounded-sm / 4px, mono + tabular-nums (technical / CLI
	 *                       refs and numerics like policy-17, 47ms, counts)
	 *             dot     → leading 6px tone dot in a quiet hairline pill, sans
	 *                       (live status indicator — the dot carries the tone,
	 *                       the container stays neutral)
	 *
	 *   tone:     neutral, electric, success, olive, amber, blue, cyan, coral,
	 *             critical, orange, violet
	 *             Match to category meaning, NOT to color preference.
	 *               electric → primary action, allow
	 *               success  → healthy, pass, resolved
	 *               olive    → secondary brand accent / highlight (use sparingly)
	 *               amber    → warning, escalate, monitor, pending
	 *               blue     → info, observe, types
	 *               cyan     → live / real-time / bright info
	 *               coral    → deny, error, destructive
	 *               critical → critical severity, hardest deny
	 *               orange   → high severity, escalate
	 *               violet   → numeric/rare callouts
	 *
	 *   variant:  solid → tinted bg + light text
	 *             soft  → 12% tint + tone-colored text (preferred default)
	 *             outline → hairline + tone text (no fill)
	 */
	export const badgeVariants = tv({
		base: 'inline-flex items-center gap-1 whitespace-nowrap align-middle font-sans text-xs font-medium [&_svg]:size-3 [&_svg]:shrink-0',
		variants: {
			shape: {
				rounded: 'rounded-md px-2 py-0.5',
				chip: 'rounded-sm px-1.5 py-0.5 font-mono tabular-nums',
				dot: 'gap-1.5 px-0 py-0 bg-transparent text-foreground'
			},
			variant: {
				solid: '',
				soft: '',
				outline: 'border bg-transparent'
			},
			tone: {
				neutral: '',
				electric: '',
				success: '',
				olive: '',
				amber: '',
				blue: '',
				cyan: '',
				coral: '',
				critical: '',
				orange: '',
				violet: ''
			}
		},
		/* Every neutral fill below is a SEMANTIC surface, never a raw `--neutral-*`
		   step. The ramp is declared once, on `:root, [data-theme='dark']`, and the
		   light theme re-tunes surfaces instead of redefining it — so `bg-neutral-800`
		   stays graphite #1f2224 under light while `text-fg-muted` flips to #4d5765,
		   which would turn a neutral chip into a black box with dark text
		   (1.9:1). `--well` is the one recessed surface in BOTH themes, so a
		   neutral chip reads against its card either way — the same treatment the
		   `dot` shape's container already uses. */
		compoundVariants: [
			// solid — tone-colored fill + inverse text, exactly like the accents; for
			// neutral the "tone color" is the metadata grey.
			{ variant: 'solid', tone: 'neutral', class: 'bg-fg-subtle text-fg-inverse' },
			{ variant: 'solid', tone: 'electric', class: 'bg-brand-electric text-fg-inverse' },
			{ variant: 'solid', tone: 'success', class: 'bg-accent-success text-fg-inverse' },
			{ variant: 'solid', tone: 'olive', class: 'bg-brand-olive text-fg-inverse' },
			{ variant: 'solid', tone: 'amber', class: 'bg-accent-amber text-fg-inverse' },
			{ variant: 'solid', tone: 'blue', class: 'bg-accent-blue text-fg-inverse' },
			{ variant: 'solid', tone: 'cyan', class: 'bg-accent-cyan text-fg-inverse' },
			{ variant: 'solid', tone: 'coral', class: 'bg-accent-coral text-fg-inverse' },
			{ variant: 'solid', tone: 'critical', class: 'bg-accent-critical text-fg-inverse' },
			{ variant: 'solid', tone: 'orange', class: 'bg-accent-orange text-fg-inverse' },
			{ variant: 'solid', tone: 'violet', class: 'bg-accent-violet text-fg-inverse' },
			// soft (default)
			{ variant: 'soft', tone: 'neutral', class: 'bg-well text-fg-muted' },
			{ variant: 'soft', tone: 'electric', class: 'bg-brand-electric/12 text-brand-electric' },
			{ variant: 'soft', tone: 'success', class: 'bg-accent-success/12 text-accent-success' },
			{ variant: 'soft', tone: 'olive', class: 'bg-brand-olive/12 text-brand-olive' },
			{ variant: 'soft', tone: 'amber', class: 'bg-accent-amber/12 text-accent-amber' },
			{ variant: 'soft', tone: 'blue', class: 'bg-accent-blue/12 text-accent-blue' },
			{ variant: 'soft', tone: 'cyan', class: 'bg-accent-cyan/12 text-accent-cyan' },
			{ variant: 'soft', tone: 'coral', class: 'bg-accent-coral/12 text-accent-coral' },
			{ variant: 'soft', tone: 'critical', class: 'bg-accent-critical/12 text-accent-critical' },
			{ variant: 'soft', tone: 'orange', class: 'bg-accent-orange/12 text-accent-orange' },
			{ variant: 'soft', tone: 'violet', class: 'bg-accent-violet/15 text-accent-violet' },
			// outline
			{ variant: 'outline', tone: 'neutral', class: 'border-border text-fg-muted' },
			{
				variant: 'outline',
				tone: 'electric',
				class: 'border-brand-electric/40 text-brand-electric'
			},
			{
				variant: 'outline',
				tone: 'success',
				class: 'border-accent-success/40 text-accent-success'
			},
			{ variant: 'outline', tone: 'olive', class: 'border-brand-olive/40 text-brand-olive' },
			{ variant: 'outline', tone: 'amber', class: 'border-accent-amber/40 text-accent-amber' },
			{ variant: 'outline', tone: 'blue', class: 'border-accent-blue/40 text-accent-blue' },
			{ variant: 'outline', tone: 'cyan', class: 'border-accent-cyan/40 text-accent-cyan' },
			{ variant: 'outline', tone: 'coral', class: 'border-accent-coral/40 text-accent-coral' },
			{
				variant: 'outline',
				tone: 'critical',
				class: 'border-accent-critical/40 text-accent-critical'
			},
			{ variant: 'outline', tone: 'orange', class: 'border-accent-orange/40 text-accent-orange' },
			{ variant: 'outline', tone: 'violet', class: 'border-accent-violet/40 text-accent-violet' }
		],
		defaultVariants: {
			shape: 'rounded',
			variant: 'soft',
			tone: 'neutral'
		}
	});

	export type BadgeTone = NonNullable<VariantProps<typeof badgeVariants>['tone']>;
	export type BadgeShape = NonNullable<VariantProps<typeof badgeVariants>['shape']>;
	export type BadgeVariant = NonNullable<VariantProps<typeof badgeVariants>['variant']>;

	export type BadgeProps = HTMLAttributes<HTMLSpanElement> & {
		shape?: BadgeShape;
		variant?: BadgeVariant;
		tone?: BadgeTone;
		children?: Snippet;
	};
</script>

<script lang="ts">
	import { cn } from '$lib/utils';
	let {
		shape = 'rounded',
		variant = 'soft',
		tone = 'neutral',
		class: className,
		children,
		...rest
	}: BadgeProps = $props();

	const dotColor = $derived(
		{
			neutral: 'bg-fg-subtle',
			electric: 'bg-brand-electric',
			success: 'bg-accent-success',
			olive: 'bg-brand-olive',
			amber: 'bg-accent-amber',
			blue: 'bg-accent-blue',
			cyan: 'bg-accent-cyan',
			coral: 'bg-accent-coral',
			critical: 'bg-accent-critical',
			orange: 'bg-accent-orange',
			violet: 'bg-accent-violet'
		}[tone]
	);
</script>

<!-- Dot badges are quietly CONTAINED (hairline + well wash, asymmetric
     padding — the leading-dot side sits tighter than the text side) so a
     govern/deny dot reads as a pill of the same weight as its chip
     neighbors instead of bare cramped text. Appended after the variant
     classes so tone compounds can't tint the container — the dot itself
     carries the tone. -->
<span
	class={cn(
		badgeVariants({ shape, variant, tone }),
		shape === 'dot' &&
			'border-hairline bg-well/40 text-foreground rounded-md border py-0.5 pr-2 pl-1.5',
		className
	)}
	{...rest}
>
	{#if shape === 'dot'}
		<span class={cn('inline-block size-1.5 rounded-full', dotColor)}></span>
	{/if}
	{@render children?.()}
</span>
