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

function isSafeOrderLinesData (data: any): boolean {
  if (typeof data !== 'string') {
    return true
  }

  const lowerData = data.toLowerCase()
  let decoded = data
  try {
    decoded = decoded.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
    decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
  } catch (e) {
    // ignore
  }
  const lowerDecoded = decoded.toLowerCase()

  // Stripping all punctuation, quotes, spaces, braces/brackets/parens, math/logical ops, etc.
  const normalized = lowerDecoded.replace(/['"`\s+\[\]\(\)\.\,\-\/\*\\\?\:\!\=\&\#\@\%]/g, '')

  const forbiddenWords = [
    'constructor',
    'prototype',
    '__proto__',
    'proto',
    'process',
    'require',
    'mainmodule',
    'childprocess',
    'exec',
    'spawn',
    'fork',
    'import',
    'global',
    'fs',
    'os',
    'path',
    'function',
    'eval',
    'string',
    'fromcharcode',
    'fromcodepoint',
    'reflect',
    'proxy',
    'symbol',
    'regexp',
    'document',
    'window'
  ]

  for (const word of forbiddenWords) {
    if (lowerData.includes(word) || lowerDecoded.includes(word) || normalized.includes(word)) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (!isSafeOrderLinesData(orderLinesData)) {
        res.status(400).json({ error: 'Blocked dangerous input' })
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
