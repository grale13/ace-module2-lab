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

function isValidBrackets (str: string): boolean {
  let index = 0
  while (true) {
    index = str.indexOf('[', index)
    if (index === -1) break

    // Find the matching ']'
    let bracketCount = 1
    let j = index + 1
    while (j < str.length && bracketCount > 0) {
      if (str[j] === '[') bracketCount++
      else if (str[j] === ']') bracketCount--
      j++
    }
    if (bracketCount > 0) {
      return false
    }
    const inside = str.substring(index + 1, j - 1)

    // Check if it is a property access or computed property
    let k = index - 1
    while (k >= 0 && /\s/.test(str[k])) {
      k--
    }
    if (k >= 0) {
      const prevChar = str[k]
      if (/[a-zA-Z0-9_\)\]\}'"`]/.test(prevChar)) {
        if (!/^\s*\d+\s*$/.test(inside)) {
          return false
        }
      }
    }
    index++
  }
  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        const orderLinesDataStr = typeof orderLinesData === 'string' ? orderLinesData : JSON.stringify(orderLinesData)
        if (orderLinesDataStr.includes('\\') || orderLinesDataStr.includes('`')) {
          throw new Error('Invalid input')
        }
        if (orderLinesDataStr.includes('//') || orderLinesDataStr.includes('/*') || orderLinesDataStr.includes('*/')) {
          throw new Error('Invalid input')
        }
        const blockedKeywordsRegex = /\b(this|constructor|prototype|__proto__|process|require|exec|spawn|function|eval|global|globalthis|window|self|document|mainmodule|child_process|buffer|system|reflect|proxy|import|module|exports|define|fs|path|os|vm|getprototypeof|setprototypeof)\b/i
        if (blockedKeywordsRegex.test(orderLinesDataStr)) {
          throw new Error('Invalid input')
        }
        if (!isValidBrackets(orderLinesDataStr)) {
          throw new Error('Invalid input')
        }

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
