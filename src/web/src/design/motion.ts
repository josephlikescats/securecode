/**
 * Shared motion variants.
 *
 * Centralised so that a card entering on the dashboard moves exactly like a
 * card entering on the findings page. Inconsistent motion is the single
 * clearest tell that an interface was assembled page by page.
 *
 * Every variant degrades to an instant state change under
 * `prefers-reduced-motion`, which the theme enforces globally by collapsing
 * durations; these variants additionally avoid transform-only cues so nothing
 * becomes invisible when motion is suppressed.
 */

import type { Variants } from 'framer-motion'

import { MOTION } from './tokens'

/** Page-level enter/exit. Paired with AnimatePresence in the layout. */
export const pageVariants: Variants = {
  initial: { opacity: 0, y: 8 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: MOTION.base, ease: MOTION.easeOut },
  },
  exit: {
    opacity: 0,
    y: -6,
    transition: { duration: MOTION.fast, ease: MOTION.ease },
  },
}

/** Parent of a group of cards; staggers its children in document order. */
export const listVariants: Variants = {
  initial: {},
  animate: {
    transition: { staggerChildren: 0.045, delayChildren: 0.04 },
  },
}

/** A single card or row inside a `listVariants` parent. */
export const itemVariants: Variants = {
  initial: { opacity: 0, y: 12 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: MOTION.base, ease: MOTION.easeOut },
  },
}

/** Hero elements: slightly longer throw, same easing family. */
export const heroVariants: Variants = {
  initial: { opacity: 0, y: 20 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: MOTION.slow, ease: MOTION.easeOut },
  },
}

/** Reveal on scroll. Used with `whileInView` and `viewport={{ once: true }}`. */
export const revealVariants: Variants = {
  initial: { opacity: 0, y: 24 },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: MOTION.slow, ease: MOTION.easeOut },
  },
}

/** Interactive affordance for cards and tiles that act as links. */
export const hoverLift = {
  whileHover: { y: -3, transition: { duration: MOTION.fast, ease: MOTION.ease } },
  whileTap: { y: -1, scale: 0.995 },
}

/** Standard viewport config so reveals trigger consistently across pages. */
export const inView = { once: true, margin: '-80px' } as const
