import { LinkPreview as HoverCardPrimitive } from 'bits-ui';
import Content from './hover-card-content.svelte';

const Root = HoverCardPrimitive.Root;
const Trigger = HoverCardPrimitive.Trigger;
const Portal = HoverCardPrimitive.Portal;

export {
	Root,
	Trigger,
	Portal,
	Content,
	//
	Root as HoverCard,
	Trigger as HoverCardTrigger,
	Content as HoverCardContent
};
