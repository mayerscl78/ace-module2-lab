/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function hasUnsafeBrackets (code: string): boolean {
  // Remove comments first
  const sanitized = code.replace(/\/\*[\s\S]*?\*\/|\/\/.*/g, '')

  for (let i = 0; i < sanitized.length; i++) {
    if (sanitized[i] === '[') {
      // Find preceding non-whitespace character
      let prevIndex = i - 1
      while (prevIndex >= 0 && /\s/.test(sanitized[prevIndex])) {
        prevIndex--
      }

      if (prevIndex < 0) {
        continue // Start of string is allowed
      }

      const prevChar = sanitized[prevIndex]

      // If it is a word character, extract the full word ending at prevIndex
      if (/[a-zA-Z0-9_$]/.test(prevChar)) {
        let wordStart = prevIndex
        while (wordStart >= 0 && /[a-zA-Z0-9_$]/.test(sanitized[wordStart])) {
          wordStart--
        }
        const word = sanitized.substring(wordStart + 1, prevIndex + 1)
        const allowedKeywords = ['return', 'yield', 'case', 'throw', 'delete', 'void', 'typeof', 'const', 'let', 'var']
        if (!allowedKeywords.includes(word)) {
          return true // Unsafe! Preceded by a variable/function name or non-allowed keyword
        }
      } else {
        // If it's a non-word character, check if it's in the allowed characters list
        const allowedChars = ['=', ':', ',', '(', ';', '[', '+', '-', '*', '/', '%', '&', '|', '^', '!', '?', '<', '>', '~']
        if (!allowedChars.includes(prevChar)) {
          return true // Unsafe! e.g., preceded by '}', ')', ']', '{', etc.
        }
      }
    }
  }
  return false
}

function isSafe (orderLinesData: string): boolean {
  const lower = orderLinesData.toLowerCase()

  // Blacklisted keywords and patterns
  const blockedKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'exec',
    'spawn',
    'child_process',
    'global',
    'eval',
    'import',
    'system',
    'object',
    'function',
    'string',
    'array',
    'number',
    'boolean',
    'regexp',
    'reflect',
    'proxy',
    'arguments',
    'caller',
    'callee',
    'getprototypeof',
    'setprototypeof',
    'getownproperty',
    'defineproperty',
    'defineproperties',
    'fromcharcode',
    'fromcodepoint'
  ]

  for (const keyword of blockedKeywords) {
    if (lower.includes(keyword)) {
      return false
    }
  }

  // Prevent unicode/hex escape bypasses in string literals
  if (/\\u[0-9a-fA-F]{4}/.test(orderLinesData) || /\\x[0-9a-fA-F]{2}/.test(orderLinesData)) {
    return false
  }

  // Prevent octal escapes
  if (/\\[0-7]{1,3}/.test(orderLinesData)) {
    return false
  }

  // Prevent unsafe bracket notation (property access / computed properties)
  if (hasUnsafeBrackets(orderLinesData)) {
    return false
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      let orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData !== 'string') {
        orderLinesData = String(orderLinesData)
      }

      if (!isSafe(orderLinesData)) {
        res.status(400).send('Invalid order lines data')
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
