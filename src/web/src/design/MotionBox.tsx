import type { ForwardRefExoticComponent } from 'react'
import { Box } from '@mui/material'
import type { BoxProps } from '@mui/material'
import { motion } from 'framer-motion'

/**
 * A `Box` that accepts framer-motion props.
 *
 * MUI types `Box` as an `OverridableComponent`, which framer-motion's
 * `motion.create` will not accept because its signature requires a
 * `ForwardRefExoticComponent`. `Box` does forward its ref at runtime, so the
 * cast is sound; it is written once here rather than at every call site, where
 * it would be easy to widen to `any` by accident.
 */
const MotionBox = motion.create(
  Box as ForwardRefExoticComponent<BoxProps>,
)

export default MotionBox
